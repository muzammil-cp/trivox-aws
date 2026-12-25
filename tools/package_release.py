"""Build only the reviewed source set. No data files, logs or credentials."""
import hashlib, zipfile, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FILES="""\
.gitignore
.gitattributes
AWS_DEPLOYMENT.md
app.py
buildspec.yml
deploy/backup.sh
deploy/build-release.sh
deploy/pipeline.yml
deploy/update.py
deploy/build_template.py
deploy/cloudformation.json
deploy/cloudshell.py
deploy/cloudwatch-agent.json
deploy/connect-tunnel.sh
deploy/containers/Dockerfile.node
deploy/containers/Dockerfile.python
deploy/containers/entrypoint.cjs
deploy/containers/entrypoint.py
deploy/containers/hosted_node.cjs
deploy/containers/hosted_python.py
deploy/first-install.py
deploy/mount-data.py
deploy/setup-host.sh
deploy/trivox-firewall
deploy/trivox-firewall.service
deploy/trivox-quota
deploy/trivox-stop-containers
deploy/trivox.env.example
deploy/trivox.service
deploy/verify-host.sh
deploy/verify_images.py
docker_runtime.py
panel_security.py
platform_support.py
requirements.txt
security_support.py
site_proxy.py
static/css/style.css
static/img/server-stack.svg
static/img/trivox-logo.svg
static/js/app.js
static/js/panel.js
static/js/security.js
static/vendor/ace-builds-LICENSE.txt
static/vendor/ace.js
static/vendor/dm-sans-LICENSE.txt
static/vendor/dm-sans.woff2
static/vendor/ext-language_tools.js
static/vendor/fa-brands-400.woff2
static/vendor/fa-solid-900.woff2
static/vendor/fontawesome-LICENSE.txt
static/vendor/icons.css
static/vendor/space-grotesk-LICENSE.txt
static/vendor/space-grotesk.woff2
static/vendor/mode-csharp.js
static/vendor/mode-css.js
static/vendor/mode-golang.js
static/vendor/mode-html.js
static/vendor/mode-java.js
static/vendor/mode-javascript.js
static/vendor/mode-json.js
static/vendor/mode-markdown.js
static/vendor/mode-php.js
static/vendor/mode-python.js
static/vendor/mode-ruby.js
static/vendor/mode-sh.js
static/vendor/mode-sql.js
static/vendor/mode-text.js
static/vendor/mode-xml.js
static/vendor/mode-yaml.js
static/vendor/socket.io-client-LICENSE.txt
static/vendor/socket.io.min.js
static/vendor/theme-monokai.js
static/vendor/xterm-LICENSE.txt
static/vendor/xterm-addon-fit-LICENSE.txt
static/vendor/xterm-addon-fit.js
static/vendor/xterm.css
static/vendor/xterm.js
templates/admin.html
templates/base.html
templates/dashboard.html
templates/login.html
templates/servers.html
tests/check_one_host.py
tests/check_runtimes.py
tests/check_setup.py
tests/test_aws.py
tests/test_delivery.py
tests/test_hosted_node.cjs
tests/test_hosting.py
tests/test_media.py
tests/test_public_links.cjs
tools/admin.py
tools/backup.py
tools/package_release.py
wsgi.py
""".splitlines()
def build(target):
    records=[]
    for name in FILES:
        p=ROOT/name
        if p.is_symlink() or p.resolve().relative_to(ROOT).as_posix()!=name:
            raise ValueError('Unexpected source path: '+name)
        raw=p.read_bytes()
        if (b'-----BEGIN ' + b'PRIVATE KEY-----') in raw:
            raise ValueError('Check source for sensitive values: '+name)
        records.append((name,raw))
    checksum=''.join(hashlib.sha256(data).hexdigest()+'  '+name+'\n' for name,data in records)
    records.append(('RELEASE.sha256',checksum.encode()))
    with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_DEFLATED) as archive:
        for name,raw in records:
            info=zipfile.ZipInfo(name,date_time=(2026,12,21,0,0,0))
            info.create_system=3
            info.external_attr=(0o100755 if name.endswith('.sh') or name in
                ('deploy/trivox-quota','deploy/trivox-firewall','deploy/trivox-stop-containers') else 0o100644)<<16
            archive.writestr(info,raw,compress_type=zipfile.ZIP_DEFLATED)
    print(target,hashlib.sha256(target.read_bytes()).hexdigest())

if __name__=='__main__':
    build(Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'trivox_aws.zip')
