"""Exercise the production media proxy, URL rewriter, redirects, and static HTML range server on loopback."""
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest import TestCase, skipUnless
import importlib, os, secrets, shutil, subprocess, sys, tempfile, threading, time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from flask import Flask
import site_proxy

class Demo(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_HEAD(self):self.do_GET()
    def do_GET(self):
        if self.path == '/broken.mp4':
            self.send_response(206)
            self.send_header('Content-Type', 'video/mp4')
            self.send_header('Content-Range', 'bytes 2-4/10')
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'23')
            return
        if self.path.startswith('/big'):
            size = 9 * 1024 * 1024
            partial = self.path == '/big-range.mp4' and self.headers.get('Range') == 'bytes=3-'
            start = 3 if partial else 0
            self.send_response(206 if partial else 200)
            if partial:
                self.send_header('Content-Range', f'bytes 3-{size-1}/{size}')
            self.send_header('Content-Type', 'text/plain' if self.path.endswith('.txt') else 'video/mp4')
            self.send_header('Content-Length', str(size-start))
            self.end_headers()
            try:
                if self.command == 'GET':
                    block = bytes(range(256)) * 256
                    self.wfile.write(block[start:])
                    for _ in range(size // len(block) - 1):
                        self.wfile.write(block)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass  # The player can stop downloading when it has enough data.
            return
        if self.path.startswith('/redir/'):
            target = self.path[len('/redir/'):]
            port = self.server.server_port
            mapping = {
                'bare': f'/web/{port}',
                'zero': f'http://0.0.0.0:{port}/next',
                'v6': f'http://[::1]:{port}/next',
                'origin443': f'https://demo.invalid:443/web/{port}/next',
                'relative': '../Part%202.html?track=1#video',
                'external': 'https://other.invalid/a',
                'empty': '',
            }
            self.send_response(302)
            if target in mapping:
                self.send_header('Location', mapping[target])
            self.end_headers()
            return
        payload=b'0123456789'
        self.server.last=dict(self.headers)
        if_range=self.headers.get('If-Range')
        partial=(self.path in ('/partial.mp4','/stream') and self.headers.get('Range')=='bytes=2-4'
                 and if_range in (None, '"match"'))
        if partial:payload=payload[2:5]
        self.send_response(206 if partial else 200)
        if partial:self.send_header('Content-Range','bytes 2-4/10')
        if self.path.endswith('woff2') or self.path.endswith('ico'):
            ctype='application/octet-stream'
        elif self.path.endswith('js'):
            ctype='application/javascript'
        else:
            ctype='video/mp4'
        self.send_header('Content-Type',ctype)
        self.send_header('Set-Cookie','test=never')
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers()
        if self.command!='HEAD':self.wfile.write(payload)

class PublicMedia(TestCase):
    @classmethod
    def setUpClass(cls):
        srv=cls.srv=ThreadingHTTPServer(('127.0.0.1',0),Demo)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        app=Flask('publictest')
        @app.route('/<path:file>')
        def show(file):
            return site_proxy.forward(srv.server_port,file,'https://demo.invalid',None)
        cls.c=app.test_client()
    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
    def test_full_and_head(self):
        for r in (self.c.get('/film.mp4'),self.c.head('/film.mp4')):
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.content_length,10)
            self.assertEqual(r.headers['Accept-Ranges'],'bytes')
            csp=r.headers['Content-Security-Policy']
            self.assertIn('sandbox allow-scripts allow-forms allow-modals allow-popups allow-downloads',csp)
            self.assertNotIn('allow-same-origin',csp)
            self.assertNotIn('allow-top-navigation',csp)
        self.assertEqual(self.c.head('/film.mp4').data,b'')
    def test_partial_and_ignored_ranges(self):
        for path in ('film.mp4','partial.mp4','stream'):
            r=self.c.get('/'+path,headers={'Range':'bytes=2-4','Authorization':'omit'})
            self.assertEqual((r.status_code,r.data,r.content_length),(206,b'234',3))
            self.assertEqual(r.headers['Content-Range'],'bytes 2-4/10')
            self.assertNotIn('Set-Cookie',r.headers)
            self.assertNotIn('Authorization',self.srv.last)
            self.assertEqual(self.srv.last['Range'],'bytes=2-4')
    def test_if_range_handling(self):
        r_ok=self.c.get('/partial.mp4',headers={'Range':'bytes=2-4','If-Range':'"match"'})
        self.assertEqual((r_ok.status_code,r_ok.data),(206,b'234'))
        self.assertEqual(self.srv.last['If-Range'],'"match"')
        r_stale=self.c.get('/partial.mp4',headers={'Range':'bytes=2-4','If-Range':'"stale"'})
        self.assertEqual((r_stale.status_code,r_stale.data),(200,b'0123456789'))
    def test_suffix_and_out_of_range(self):
        self.assertEqual(self.c.get('/film.mp4',headers={'Range':'bytes=-4'}).data,b'6789')
        self.assertEqual(self.c.get('/film.mp4',headers={'Range':'bytes=-500'}).data,b'0123456789')
        r=self.c.get('/film.mp4',headers={'Range':'bytes=10-'})
        self.assertEqual((r.status_code,r.headers['Content-Range']),(416,'bytes */10'))

    def test_large_media_streams_and_seeks(self):
        size = 9 * 1024 * 1024
        for path, headers, status, start in (
            ('/big.mp4', {}, 200, 0),
            ('/big.mp4', {'Range': 'bytes=0-'}, 206, 0),
            ('/big-range.mp4', {'Range': 'bytes=3-'}, 206, 3),
        ):
            with self.c.get(path, headers=headers, buffered=False) as r:
                self.assertEqual((r.status_code, r.content_length), (status, size-start))
                if status == 206:
                    self.assertEqual(r.headers['Content-Range'], f'bytes {start}-{size-1}/{size}')
                chunks = iter(r.response)
                first = next(chunks)
                self.assertLessEqual(len(first), 65536)
                self.assertEqual(first[:5], bytes(range(start, start+5)))
                self.assertEqual(len(first) + sum(map(len, chunks)), size-start)
        with self.c.get('/big.mp4', headers={'Range': 'bytes=-5'}) as r:
            self.assertEqual((r.status_code, r.data), (206, bytes(range(251, 256))))
        self.assertEqual(self.c.get('/big.txt').status_code, 502)
        self.assertEqual(self.c.get('/broken.mp4', headers={'Range': 'bytes=2-4'}).status_code, 502)
        with self.c.get('/big.mp4', buffered=False) as cancelled:
            self.assertEqual(len(next(iter(cancelled.response))), 65536)
        self.assertEqual(self.c.head('/big.mp4').content_length, size)
    def test_font_and_icon_mime(self):
        self.assertEqual(self.c.get('/archivo.woff2').mimetype,'font/woff2')
        self.assertEqual(self.c.get('/favicon.ico').mimetype,'image/x-icon')
    def test_redirect_normalization(self):
        port=self.srv.server_port
        for name,expected in [
            ('bare',f'/web/{port}/'),
            ('zero',f'/web/{port}/next'),
            ('v6',f'/web/{port}/next'),
            ('origin443',f'/web/{port}/next'),
            ('relative',f'/web/{port}/Part%202.html?track=1#video'),
        ]:
            r=self.c.get('/redir/'+name)
            self.assertEqual((r.status_code,r.headers.get('Location')),(302,expected))
        self.assertEqual(self.c.get('/redir/empty').status_code,502)
        self.assertEqual(self.c.get('/redir/external').status_code,502)


class RewriteAndStaticTests(TestCase):
    @classmethod
    def setUpClass(cls):
        if 'app' in sys.modules:
            cls.panel = sys.modules['app']
            cls.temp = None
        else:
            cls.temp = tempfile.TemporaryDirectory()
            os.environ.setdefault('TRIVOX_DATA_DIR', cls.temp.name)
            os.environ.setdefault('TRIVOX_BACKGROUND', '0')
            os.environ.setdefault('TRIVOX_ENV', 'test')
            os.environ.setdefault('TRIVOX_SECRET_KEY', secrets.token_hex(16))
            os.environ.setdefault('TRIVOX_MANAGED_TUNNEL', '1')
            cls.panel = importlib.import_module('app')

    @classmethod
    def tearDownClass(cls):
        if cls.temp:
            cls.temp.cleanup()

    def test_html_css_js_rewriting(self):
        rw = self.panel._rewrite_proxied_urls
        html = (
            '<!doctype html><html><head><meta charset="utf-8">'
            '<style>@import "/a.css"; body{background:url(/bg.jpg)}</style></head>'
            '<body><!-- <a href="/ignored">x</a> -->'
            '<a href="/next.html">Next</a><a href=/unquoted>U</a>'
            '<a href="/web/5001/stay">S</a><a href="//cdn.example/x">C</a>'
            '<video src="/film.mp4" poster="/cover.jpg"></video>'
            '<img srcset="/a.jpg 1x, /b.jpg 2x">'
            '<form action="/go"><button formaction="/alt" onclick="if (x > 1) location.assign(\'/done\')">Go</button></form>'
            '<meta http-equiv="refresh" content="0; url=/home">'
            '<script>location.href="/p2";window.location.replace(`/p3/${id}`);window.open(\'/pop\');location.href="/web/5001/ok";</script>'
            '</body></html>'
        )
        out = rw(html, 5001, is_html=True)
        for token in (
            '@import "/web/5001/a.css"',
            'url(/web/5001/bg.jpg)',
            '<!-- <a href="/ignored">x</a> -->',
            'href="/web/5001/next.html"',
            'href=/web/5001/unquoted',
            'href="/web/5001/stay"',
            'href="//cdn.example/x"',
            'src="/web/5001/film.mp4"',
            'poster="/web/5001/cover.jpg"',
            'srcset="/web/5001/a.jpg 1x, /web/5001/b.jpg 2x"',
            'action="/web/5001/go"',
            'formaction="/web/5001/alt"',
            "location.assign('/web/5001/done')",
            'content="0; url=/web/5001/home"',
            'location.href="/web/5001/p2"',
            'window.location.replace(`/web/5001/p3/${id}`)',
            "window.open('/web/5001/pop')",
            'location.href="/web/5001/ok"',
            'data-cfasync="false"',
        ):
            self.assertIn(token, out)
        # Keep charset before injected shim.
        self.assertLess(out.index('charset="utf-8"'), out.index('data-cfasync="false"'))
        # Fragment omits shim.
        frag = rw('<a href="/hello">Hi</a>', 5001, is_html=True)
        self.assertEqual(frag, '<a href="/web/5001/hello">Hi</a>')
        # External JS rewrite.
        self.assertEqual(
            rw('window.location="/next"; if (a / b > 1) {}', 5001, is_js=True),
            'window.location="/web/5001/next"; if (a / b > 1) {}',
        )

    def test_sandboxed_canvas_sources_request_anonymous_cors(self):
        html = (
            '<img src="/hero.png" alt="check crossorigin here">'
            '<VIDEO poster="/still.png"><source src="/clip.mp4"></VIDEO>'
            '<audio data-crossorigin="example" src="/track.ogg"></audio>'
            '<img crossorigin src="a"><video CROSSORIGIN="use-credentials"></video>'
            '<img-card></img-card><!-- <img src="/unchanged"> -->'
        )
        rewrite = self.panel._rewrite_proxied_urls
        result = rewrite(html, 5001, is_html=True, sandboxed=True)
        self.assertEqual(result.count('crossorigin="anonymous"'), 3)
        self.assertIn('<img crossorigin="anonymous" src="/web/5001/hero.png"', result)
        self.assertIn('<VIDEO crossorigin="anonymous" poster="/web/5001/still.png">', result)
        self.assertIn('<source src="/web/5001/clip.mp4">', result)
        self.assertIn('<img crossorigin src="a"><video CROSSORIGIN="use-credentials">', result)
        self.assertIn('<img-card></img-card><!-- <img src="/unchanged"> -->', result)
        self.assertNotIn('crossorigin="anonymous"', rewrite(html, 5001, is_html=True))

    @skipUnless(shutil.which('node'), 'Node.js required')
    def test_dynamic_canvas_sources_set_cors_before_loading(self):
        shim = self.panel._build_site_nav_shim(5001).split('>', 1)[1].rsplit('</script>', 1)[0]
        # Observe the CORS mode at the instant the native setter starts a fetch.
        fixture = """
        const assert = require('node:assert/strict');
        global.window = global.self = global;
        self.origin = 'null';
        class Element {
            hasAttribute(key) { return key === 'crossorigin' && this.crossOrigin != null; }
            setAttribute(key, value) { this.request = [value, this.crossOrigin]; }
        }
        class HTMLImageElement extends Element {
            get src() { return this.request[0]; }
            set src(value) { this.request = [value, this.crossOrigin]; }
        }
        class HTMLMediaElement extends Element {}
        class Document {
            addEventListener() {}
            createElement(tag) { return tag === 'video' ? new HTMLMediaElement() : new Element(); }
        }
        global.document = new Document();
        Object.assign(window, { HTMLImageElement, HTMLMediaElement });
        """
        checks = """
        const photo = new HTMLImageElement();
        photo.src = '/photo.png';
        assert.deepEqual(photo.request, ['/web/5001/photo.png', 'anonymous']);
        const still = new HTMLImageElement();
        still.setAttribute('src', 'still.webp');
        assert.deepEqual(still.request, ['still.webp', 'anonymous']);
        assert.equal(document.createElement('video').crossOrigin, 'anonymous');
        assert.equal(document.createElement('div').crossOrigin, undefined);
        photo.crossOrigin = 'use-credentials';
        photo.src = '/second.png';
        assert.equal(photo.request[1], 'use-credentials');
        self.origin = 'https://panel.invalid';
        const local = new HTMLImageElement();
        local.src = 'local.png';
        assert.equal(local.request[1], undefined);
        """
        subprocess.run(['node', '-'], input=fixture + shim + checks, text=True, check=True, timeout=15)

    def test_absolute_urls_modules_and_computed_destinations(self):
        rw = self.panel._rewrite_proxied_urls
        with self.panel.app.test_request_context(base_url='https://panel.invalid'):
            html = rw(
                '<base href="/"><a href="https://panel.invalid/notes.html?x=1#film">Next</a>'
                '<video src="http://127.0.0.1:5001/film.mp4"></video>'
                '<a href="https://elsewhere.invalid/">Elsewhere</a>', 5001, is_html=True)
            self.assertIn('<base href="/web/5001/">', html)
            self.assertIn('href="/web/5001/notes.html?x=1#film"', html)
            self.assertIn('src="/web/5001/film.mp4"', html)
            self.assertIn('href="https://elsewhere.invalid/"', html)
        css = 'p {background: url("/my image.jpg")}'
        self.assertIn('url("/web/5001/my image.jpg")', rw(css, 5001))
        js = '''import {next} from "/app.js";
            const module = import('/web/5001/more.js');
            // location.href = next
            let location = other;
            const s = "location.assign(next)";
            window.location.replace(next);
            window.location.href = button.dataset.url;'''
        result = rw(js, 5001, is_js=True)
        for token in ('from "/web/5001/app.js"', "import('/web/5001/more.js')",
                      '// location.href = next', 'let location = other;', '"location.assign(next)"',
                      'globalThis.__trivoxNav.replace(next)', 'globalThis.__trivoxNav.href=button.dataset.url'):
            self.assertIn(token, result)

    def test_preserve_upload_names_and_reject_unsafe_paths(self):
        split = self.panel._sanitize_upload_relpath
        self.assertEqual(split('_assets/Été 2.mp4'), ['_assets', 'Été 2.mp4'])
        for invalid in ('../clip.mp4', 'x/../index.html', '/absolute', r'C:\outside', 'sub/..', 'x/NUL.txt'):
            self.assertIsNone(split(invalid))

    def test_static_html_server_range_and_mime(self):
        import http.client, socket
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'index.html').write_text('<h1>Hi</h1>', encoding='utf-8')
            (Path(folder) / 'clip.mp4').write_bytes(b'0123456789')
            (Path(folder) / 'font.woff2').write_bytes(b'wOF2')
            proc = subprocess.Popen(
                [sys.executable, '-u', '-c', self.panel.HTML_SERVER_SCRIPT, folder, 'index.html', str(port)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                env={**os.environ, 'PORT': str(port)},
            )
            try:
                for _ in range(30):
                    try:
                        c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                        c.request('GET', '/?track=1')
                        r = c.getresponse(); body = r.read(); c.close()
                        if r.status == 200:
                            break
                    except OSError:
                        time.sleep(0.1)
                self.assertEqual((r.status, body), (200, b'<h1>Hi</h1>'))
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                c.request('GET', '/clip.mp4', headers={'Range': 'bytes=2-5'})
                r = c.getresponse(); body = r.read(); c.close()
                self.assertEqual((r.status, body, r.getheader('Content-Range')), (206, b'2345', 'bytes 2-5/10'))
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                c.request('GET', '/clip.mp4', headers={'Range': 'bytes=20-'})
                r = c.getresponse(); r.read(); c.close()
                self.assertEqual((r.status, r.getheader('Content-Range')), (416, 'bytes */10'))
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                c.request('GET', '/font.woff2')
                r = c.getresponse(); r.read(); c.close()
                self.assertEqual(r.getheader('Content-Type'), 'font/woff2')
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
