"""One-host HTTP publishing for trusted student demos, mounted at /web/<port>/.

The caller must verify server ownership of the port, suspension and running state.
Never expose an arbitrary local endpoint. Do not use this as hostile-tenant isolation.
"""
import http.client
import re
from werkzeug.http import parse_range_header, parse_content_range_header
from urllib.parse import quote, urljoin, urlsplit
from flask import request, Response

MAX_BODY = 8 * 1024 * 1024
CHUNK_SIZE = 64 * 1024
TYPES = frozenset("""
text/html text/css text/plain text/javascript application/javascript application/json
application/manifest+json text/csv
image/png image/jpeg image/gif image/webp image/avif image/x-icon image/vnd.microsoft.icon image/svg+xml
font/woff font/woff2 font/ttf font/otf
audio/mpeg audio/mp4 audio/ogg audio/wav audio/aac audio/flac audio/webm
video/mp4 video/webm video/ogg video/quicktime text/vtt
""".split())
MIME_ALIASES = {
    'woff': 'font/woff', 'woff2': 'font/woff2', 'otf': 'font/otf', 'ttf': 'font/ttf',
    'mp4': 'video/mp4', 'm4v': 'video/mp4', 'webm': 'video/webm', 'ogv': 'video/ogg', 'mov': 'video/quicktime',
    'mp3': 'audio/mpeg', 'm4a': 'audio/mp4', 'ogg': 'audio/ogg', 'oga': 'audio/ogg',
    'opus': 'audio/ogg', 'wav': 'audio/wav', 'aac': 'audio/aac', 'flac': 'audio/flac',
    'jpg': 'image/jpeg', 'jpeg': 'image/jpeg', 'png': 'image/png', 'gif': 'image/gif',
    'webp': 'image/webp', 'avif': 'image/avif', 'ico': 'image/x-icon', 'svg': 'image/svg+xml',
    'js': 'application/javascript', 'mjs': 'application/javascript', 'cjs': 'application/javascript',
    'css': 'text/css', 'html': 'text/html', 'htm': 'text/html', 'json': 'application/json',
    'webmanifest': 'application/manifest+json', 'vtt': 'text/vtt', 'csv': 'text/csv',
}
NON_RANGE_EXTS = (
    '.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.json', '.xml', '.svg', '.txt',
    '.woff', '.woff2', '.ttf', '.otf', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico',
)
METHODS = 'GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE'


def normalize_mime(mime, subpath, status=200):
    clean = (mime or 'text/plain').split(';')[0].strip().lower()
    suffix = subpath.lower().rsplit('.', 1)[-1] if '.' in subpath else ''
    if status in (200, 206) and clean in (
            'application/octet-stream', 'application/x-font-woff', 'application/font-woff',
            'application/font-woff2', 'application/x-javascript', 'application/mp4', 'binary/octet-stream'):
        return MIME_ALIASES.get(suffix, clean)
    return clean


def _normalize_host_port(scheme, netloc):
    parsed = urlsplit(f'{scheme}://{netloc}')
    if not parsed.hostname:
        return ''
    host = parsed.hostname.lower()
    try:
        p = parsed.port
    except ValueError:
        return ''
    default_port = 443 if scheme == 'https' else 80
    return f'{host}:{p or default_port}'


def rewrite_redirect_location(raw_location, port, origin, target, prefix):
    if not raw_location or not raw_location.strip():
        return None
    base = f'http://127.0.0.1:{port}'
    location = urlsplit(urljoin(base + target, raw_location.strip()))
    if location.scheme not in ('http', 'https'):
        return None
    allowed = {
        _normalize_host_port('http', f'127.0.0.1:{port}'),
        _normalize_host_port('http', f'localhost:{port}'),
        _normalize_host_port('http', f'0.0.0.0:{port}'),
        _normalize_host_port('http', f'[::1]:{port}'),
    }
    origin_parts = urlsplit(origin)
    if origin_parts.hostname:
        origin_scheme = origin_parts.scheme or 'https'
        allowed.add(_normalize_host_port(origin_scheme, origin_parts.netloc))
        allowed.add(_normalize_host_port('http', origin_parts.hostname))
        allowed.add(_normalize_host_port('https', origin_parts.hostname))
    if (_normalize_host_port(location.scheme, location.netloc) not in allowed
            or '\\' in location.path or re.search(r'%(?:2e|2f|5c)', location.path, re.I)
            or '..' in location.path.split('/')):
        return None
    if location.path == prefix:
        path = prefix + '/'
    elif location.path.startswith(prefix + '/'):
        path = location.path
    else:
        path = prefix + '/' + location.path.lstrip('/')
    return location._replace(scheme='', netloc='', path=path).geturl()


def reply(port, origin, data, status, mime='text/plain', location=None):
    # Construct all headers here. Discard upstream cookies, service worker scope,
    # auth, reporting, framing, cross-site and other browser control headers.
    scope = f'{origin}/web/{port}/'
    res = Response(data, status=status, mimetype=mime)
    res.headers.update({
        'Content-Security-Policy': (
            "sandbox allow-scripts allow-forms allow-modals allow-popups allow-downloads; default-src 'none'; "
            f"script-src 'unsafe-inline' {scope}; style-src 'unsafe-inline' {scope}; "
            f"img-src data: blob: {scope}; font-src data: {scope}; media-src blob: {scope}; "
            f"connect-src {scope}; form-action {scope}; base-uri {scope}; "
            "frame-ancestors 'none'; worker-src 'none'; object-src 'none'"
        ),
        'Cross-Origin-Opener-Policy': 'same-origin',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store, no-transform',
        # Public responses have no credentials. Sandboxed JS has an opaque origin.
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': METHODS,
        'Access-Control-Allow-Headers': 'Content-Type, Range',
        'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length',
    })
    if location:
        res.headers['Location'] = location
    return res


def media_reply(port, origin, data, status, mime, total, span=None):
    res = reply(port, origin, data, status, mime)
    if total is None:
        res.automatically_set_content_length = False
        res.headers.pop('Content-Length', None)
        return res
    res.headers['Accept-Ranges'] = 'bytes'
    if span:
        start, stop = span
        res.headers['Content-Range'] = f'bytes {start}-{stop-1}/{total}'
        res.content_length = stop - start
    elif status == 416:
        res.headers['Content-Range'] = f'bytes */{total}'
    else:
        res.headers['Content-Length'] = str(total)
    return res


def _range_span(wanted, total):
    # A suffix larger than the resource denotes the entire resource.
    if total and wanted.ranges[0][0] < -total:
        return 0, total
    return wanted.range_for_length(total)


def _media_chunks(upstream, skip, count):
    # A server that ignores Range sends a 200. Discard the prefix in bounded
    # chunks and stop reading as soon as the requested interval is complete.
    while skip:
        chunk = upstream.read(min(CHUNK_SIZE, skip))
        if not chunk:
            raise http.client.IncompleteRead(b'', skip)
        skip -= len(chunk)
    while count is None or count > 0:
        chunk = upstream.read1(CHUNK_SIZE) if count is None else upstream.read(min(CHUNK_SIZE, count))
        if not chunk:
            if count:
                raise http.client.IncompleteRead(b'', count)
            return
        yield chunk
        if count is not None:
            count -= len(chunk)


def serve_media(port, origin, upstream, mime, wanted):
    """Serve a full or single-range media GET. The caller owns connection cleanup."""
    status = upstream.status
    raw_size = upstream.getheader('Content-Length', '')
    size = int(raw_size) if not upstream.chunked and re.fullmatch(r'[0-9]{1,18}', raw_size) else None
    total, span, skip = size, None, 0
    if status == 206:
        cr = parse_content_range_header(upstream.getheader('Content-Range', ''))
        if (not wanted or not cr or cr.units != 'bytes' or cr.length is None
                or cr.start is None or cr.stop is None or cr.stop > cr.length
                or (size is not None and size != cr.stop - cr.start)
                or _range_span(wanted, cr.length) != (cr.start, cr.stop)):
            return reply(port, origin, 'Invalid partial response.', 502)
        total, span, size = cr.length, (cr.start, cr.stop), cr.stop - cr.start
        if size <= CHUNK_SIZE:
            data = upstream.read(size + 1)
            if len(data) != size:
                return reply(port, origin, 'Invalid partial response.', 502)
            return media_reply(port, origin, data, 206, mime, total, span)
    elif wanted and 'If-Range' not in request.headers:
        if total is None:
            # A live or chunked 200 without a length cannot be sliced reliably.
            # Start sending it immediately instead of waiting for the end.
            return media_reply(port, origin, _media_chunks(upstream, 0, None), 200, mime, None)
        span = _range_span(wanted, total)
        if not span:
            return media_reply(port, origin, b'', 416, 'text/plain', total)
        status, skip, size = 206, span[0], span[1] - span[0]
    return media_reply(port, origin, _media_chunks(upstream, skip, size), status, mime, total, span)


def forward(port, subpath, origin, rewrite):
    def fail(message, status):
        return reply(port, origin, message, status)

    if request.headers.get('Service-Worker') or request.headers.get('Sec-Fetch-Dest') in (
            'serviceworker', 'sharedworker', 'worker'):
        return fail('Workers are disabled on public demo sites.', 403)
    if request.method == 'OPTIONS':
        return reply(port, origin, b'', 204)
    if request.method not in METHODS.split(', '):
        return fail('Method not supported.', 405)
    prefix = f'/web/{port}'
    # The port is an integer read from the registry. The host is never client supplied.
    target = '/' + quote(subpath.lstrip('/'), safe="/:@!$&'()*+,;=-._~")
    if request.query_string:
        target += '?' + request.query_string.decode('ascii', 'replace')
    headers = {h: request.headers[h] for h in ('Accept', 'Accept-Language', 'Content-Type')
               if h in request.headers}
    headers.update({'Host': f'127.0.0.1:{port}', 'X-Forwarded-Proto': 'https',
                    'X-Forwarded-Host': urlsplit(origin).hostname, 'X-Forwarded-Prefix': prefix,
                    'Accept-Encoding': 'identity'})
    # Forward exactly one byte range for non-document responses. HTML/CSS/JS are rewritten as a unit.
    raw = request.headers.get('Range', '')
    wanted = None
    if (request.method == 'GET'
            and len(raw) <= 96 and re.fullmatch(r'bytes=(?:[0-9]{1,18}-[0-9]{0,18}|-[1-9][0-9]{0,17})', raw)):
        wanted = parse_range_header(raw)
        if wanted and subpath and not subpath.endswith('/') and not subpath.lower().endswith(NON_RANGE_EXTS):
            headers['Range'] = raw
            if_range = request.headers.get('If-Range', '')
            if if_range and len(if_range) <= 256 and '\r' not in if_range and '\n' not in if_range:
                headers['If-Range'] = if_range
    body = None
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        if (request.content_length or 0) > MAX_BODY:
            return fail('Demo request exceeds 8 MiB.', 413)
        body = request.stream.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            return fail('Demo request exceeds 8 MiB.', 413)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=12)
    upstream = None
    try:
        conn.request(request.method, target, body=body, headers=headers)
        upstream = conn.getresponse()
        status = upstream.status
        if status in (301, 302, 303, 307, 308):
            # Allow navigation within this workspace. Do not redirect to the panel.
            rewritten_loc = rewrite_redirect_location(
                upstream.getheader('Location', ''), port, origin, target, prefix
            )
            if not rewritten_loc:
                return fail('Only local redirects are supported.', 502)
            return reply(port, origin, '', status, location=rewritten_loc)
        if status in (204, 304):
            return reply(port, origin, b'', status)
        if not 200 <= status < 600:
            return fail('Only standard HTTP responses are supported.', 502)
        if (upstream.getheader('Content-Encoding') or 'identity').strip().lower() != 'identity':
            return fail('Return an uncompressed HTTP response.', 502)
        mime = normalize_mime(upstream.getheader('Content-Type', 'text/plain'), subpath, status)
        if status == 416 and wanted:
            cr = parse_content_range_header(upstream.getheader('Content-Range',''))
            if cr and cr.units == 'bytes' and cr.length is not None:
                return media_reply(port, origin, b'', 416, 'text/plain', cr.length)
            return fail('Requested range unavailable.', 416)
        if mime not in TYPES:
            return fail('File type unsupported by the demo proxy.', 415)
        media = mime.startswith(('video/', 'audio/'))
        if request.method == 'HEAD' and status == 200:
            length = upstream.getheader('Content-Length', '')
            size = int(length) if re.fullmatch(r'[0-9]{1,18}', length) else None
            if media:
                return media_reply(port, origin, b'', 200, mime, size)
            res = reply(port, origin, b'', 200, mime)
            res.automatically_set_content_length = False
            res.headers.pop('Content-Length', None)
            if size is not None and mime not in ('text/html', 'text/css', 'text/javascript', 'application/javascript'):
                res.headers['Content-Length'] = str(size)
            return res
        if media and status in (200, 206) and request.method == 'GET':
            res = serve_media(port, origin, upstream, mime, wanted)
            if res.is_streamed:
                # WSGI closes the response even if a player cancels or seeks.
                res.call_on_close(upstream.close)
                res.call_on_close(conn.close)
                conn = None
            return res
        if status == 206:
            return fail('Invalid partial response.', 502)
        data = upstream.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            return fail('Demo response exceeds 8 MiB.', 502)
        if rewrite:
            if mime in ('text/html', 'text/css'):
                data = rewrite(data.decode('utf-8', 'replace'), port, is_html=mime == 'text/html',
                               sandboxed=True).encode('utf-8')
            elif mime in ('text/javascript', 'application/javascript'):
                data = rewrite(data.decode('utf-8', 'replace'), port, is_js=True).encode('utf-8')
        return reply(port, origin, data, status, mime)
    except (OSError, http.client.HTTPException, ValueError, UnicodeError):
        return fail('Waiting for your app. Check the console and listen on the assigned PORT.', 502)
    finally:
        if conn is not None:
            if upstream is not None:
                upstream.close()
            conn.close()
