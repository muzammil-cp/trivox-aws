"""Run separately: python tests/check_one_host.py. No AWS calls, cloudflared or Docker.
Uses Flask's test client + two real, temporary HTTP servers on loopback only.
"""
from contextlib import closing, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, os, secrets, sys, tempfile, threading
from pathlib import Path
from unittest.mock import patch
from werkzeug.security import generate_password_hash

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.backup import create, restore

class Demo(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        self.server.received = (self.path, self.headers)
        body = f'<h1>{self.server.server_port}</h1><a href="/hello">Hello</a>'.encode()
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Set-Cookie','blocked=1')
        self.send_header('X-Upstream-Test','must not propagate')
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        self.server.body = self.rfile.read(int(self.headers.get('Content-Length','0')))
        self.do_GET()

def run():
    with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
        data=Path(td)/'data'
        host='https://trivoxgaming-host.indevs.in'
        for line in (ROOT/'deploy/trivox.env.example').read_text().splitlines():
            if '=' in line:
                k,v=line.split('=',1)
                os.environ[k]=v
        os.environ.update(TRIVOX_SECRET_KEY=secrets.token_hex(32),TRIVOX_DATA_DIR=str(data),TRIVOX_BACKGROUND='0')
        import app
        app.app.config.update(TESTING=True)
        # Windows psutil can require additional rights. Real socket binds are still checked.
        if os.name=='nt':
            stack.enter_context(patch.object(app.psutil,'net_connections',return_value=[]))
        assert app.DOCKER_MODE and app.PUBLIC_DOMAIN==host and not app.SITES_DOMAIN
        assert set(app.VALID_RUNTIMES)=={'python','nodejs','html'}
        password=secrets.token_hex(16)
        with closing(app.get_db()) as db:
            db.execute('INSERT INTO users(username,password,is_admin) VALUES(?,?,1)',('labadmin',generate_password_hash(password)))
            db.execute('INSERT INTO blocked_ports(port) VALUES(5002)')
            db.commit()
        def get(client,path,**kw):
            return client.get(path,base_url=host,**kw)
        def post(client,path,**kw):
            with client.session_transaction(base_url=host) as sess:
                token=sess['csrf_token']
            return client.post(path,base_url=host,headers={'X-CSRF-Token':token,'Origin':host},**kw)
        def login(name):
            c=app.app.test_client()
            assert get(c,'/login').status_code==200
            assert post(c,'/login',data=dict(username=name,password=password)).status_code==302
            return c
        admin=login('labadmin')
        public=app.app.test_client()
        assert get(public,'/healthz').json=={'status':'ok'}
        assert public.get('/login',base_url='https://wrong.example.org').status_code==400
        assert get(public,'/admin').status_code==302
        assert get(admin,'/admin').status_code==200
        for user,num,rt in [('alice',2,'python'),('bob',1,'nodejs')]:
            r=post(admin,'/admin/create_user',data=dict(username=user,password=password,mem=256,cpu=20,disk=256,port='',runtime_type=rt,max_servers=num))
            assert r.status_code==302
        rows=get(admin,'/admin/users_ports').json['servers']
        rows=[r for r in rows if r['username']!='labadmin']
        assert [r['username'] for r in rows]==['alice','alice','bob']
        ports={r['port'] for r in rows}
        assert len(ports)==3 and ports.isdisjoint({5002,8080})
        for r in rows:
            assert r['public_url']==host+'/web/'+str(r['port'])+'/'
            assert r['public_url'].encode() in get(admin,'/admin').data
            assert get(public,'/web/%s/'%r['port']).status_code==503
        print('Assigned:',[(r['username'],r['public_url']) for r in rows])
        a,b=login('alice'),login('bob')
        assert get(a,'/servers').status_code==200
        assert get(a,'/admin/users_ports').status_code==403
        assert get(a,'/api/status?server_id='+str(rows[2]['id'])).status_code==403
        assert get(public,'/web/8080/').status_code==400
        assert get(public,'/web/5002/').status_code==404
        assert get(public,'/api/status',headers={'Referer':host+'/web/5001/'}).status_code==401
        assert a.post('/api/start',base_url=host).status_code==403
        for c,r in [(a,rows[0]),(a,rows[1]),(b,rows[2])]:
            suffix='?server_id='+str(r['id'])
            assert r['public_url'].encode() in get(c,'/dashboard'+suffix).data
            assert get(c,'/api/status'+suffix).json['public_url']==r['public_url']
            assert get(c,'/api/startup'+suffix).json['public_url']==r['public_url']
        servers=[]
        for r in [rows[0],rows[2]]:
            srv=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',r['port']),Demo))
            threading.Thread(target=srv.serve_forever,daemon=True).start()
            stack.callback(srv.shutdown)
            servers.append(srv)
        with patch.object(app.proc_manager,'get_status',return_value='Running'):
            for srv in servers:
                prefix=f'/web/{srv.server_port}/'
                response=get(admin,prefix+'?v=1',headers={'Authorization':'test','Cf-Access-Jwt-Assertion':'test'})
                assert response.status_code==200 and f'<h1>{srv.server_port}</h1>'.encode() in response.data
                assert (prefix+'hello').encode() in response.data
                assert not response.headers.get('Set-Cookie') and 'X-Upstream-Test' not in response.headers
                assert 'sandbox allow-scripts' in response.headers['Content-Security-Policy']
                path,headers=srv.received
                assert path=='/?v=1' and headers['X-Forwarded-Prefix']==prefix.rstrip('/')
                assert all(k not in headers for k in ['Cookie','Authorization','Cf-Access-Jwt-Assertion'])
                assert public.post(prefix+'send',base_url=host,data={'q':'ok'},headers={'Origin':'null'}).status_code==200
                assert srv.body==b'q=ok'
                assert get(public,prefix,headers={'Service-Worker':'script'}).status_code==403
            suffix='?server_id='+str(rows[0]['id'])
            with closing(app.get_db()) as db:
                other_free = app.find_free_port(db)
            assert other_free not in ports and other_free
            assert post(a,'/api/startup'+suffix,json={'port':other_free}).status_code==409
            assert post(a,'/api/startup'+suffix,json={'port':rows[2]['port']}).status_code==400
        with closing(app.get_db()) as db:
            db.execute("UPDATE users SET is_suspended=1 WHERE username='bob'")
            db.commit()
        assert get(public,'/web/%d/'%rows[2]['port']).status_code==403
        app.init_db()
        assert get(a,'/api/status'+suffix).json['port']==rows[0]['port']
        create(data,Path(td)/'test.tar.gz')
        restore(Path(td)/'test.tar.gz',Path(td)/'recovery')
        print('PASS: one host, public HTTP, two users, three assignments, CSRF, suspension, restart and restore.')
if __name__=='__main__':
    run()
