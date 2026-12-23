"""Fresh AL2023 host only. Run as root in the staged release after mounting the verified data volume."""
from pathlib import Path
import os, re, secrets, shutil, subprocess, sys, time

APP=Path('/opt/trivox')
DATA=Path('/srv/trivox')
ETC=Path('/etc/trivox')
SRC=Path(__file__).resolve().parents[1]
def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args],check=True,**kwargs)
def output(*args):
    return run(*args,capture_output=True,text=True).stdout.strip()
def require(ok,reason):
    if not ok: raise SystemExit(reason)
def private(path,value):
    with path.open('x',encoding='utf8') as f:
        os.fchmod(f.fileno(),0o600)
        f.write(value)

def main():
    require(os.geteuid()==0 and sys.platform=='linux','Run on the EC2 host as root.')
    bucket=os.environ.get('BACKUP_BUCKET','')
    require(re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', bucket),'Missing stack bucket.')
    require(os.environ.get('PROJECT')=='trivox-capstone' and os.environ.get('LOG_GROUP')=='/trivox/trivox-capstone'
            and os.environ.get('AWS_REGION')=='ap-south-1','Use the generated stack variables.')
    require(os.path.ismount(DATA) and output('findmnt','-n','-o','FSTYPE','--mountpoint',DATA)=='xfs','Missing data volume.')
    source=output('findmnt','-n','-o','SOURCE','--mountpoint',DATA)
    serial=output('lsblk','-nd','-o','SERIAL',source).replace('-','')
    require(serial and serial==os.environ.get('DATA_VOLUME','').replace('-',''),'Data volume serial does not match.')
    require(not any(DATA.iterdir()),'Existing application data found. Back up and plan an upgrade separately.')
    require(not APP.exists() and not ETC.exists() and not Path('/etc/systemd/system/trivox.service').exists(),
            'Existing installation or partial install detected. Inspect it first. No files were overwritten.')
    os.umask(0o022)
    APP.mkdir(mode=0o755)
    # Only copy deployment files, never staging-directory content or local credentials.
    for path in (SRC/'RELEASE.sha256').read_text().splitlines():
        digest,name=path.split('  ',1)
        import hashlib
        src=SRC/name
        require(not src.is_symlink() and src.resolve().is_relative_to(SRC) and
                hashlib.sha256(src.read_bytes()).hexdigest()==digest,'Invalid manifest entry.')
        dest=APP/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src,dest)
        dest.chmod(0o644)
    shutil.copyfile(SRC/'RELEASE.sha256', APP/'RELEASE.sha256')
    os.chdir(APP)
    ETC.mkdir(mode=0o700)
    template=(APP/'deploy/trivox.env.example').read_text()
    private(ETC/'panel.env',template.replace('GENERATE_ON_EC2',secrets.token_hex(32)))
    private(ETC/'backup.env','AWS_REGION=ap-south-1\nPROJECT=trivox-capstone\nBACKUP_BUCKET='+bucket+
            '\nDATA_VOLUME='+os.environ['DATA_VOLUME']+'\n')
    run('bash','deploy/setup-host.sh')
    run('sudo','-u','trivox','env','TRIVOX_DATA_DIR=/srv/trivox','TRIVOX_BACKGROUND=0','TRIVOX_MANAGED_TUNNEL=1',
        APP/'.venv/bin/python',APP/'tools/admin.py','labadmin')
    cw=(APP/'deploy/cloudwatch-agent.json').read_text().replace('REPLACE_LOG_GROUP',os.environ['LOG_GROUP'])
    private(ETC/'cloudwatch.json',cw)
    run('systemctl','enable','--now','trivox')
    for i in range(30):
        try:
            if '"ok"' in output('curl','-fsS','--max-time','3','-H','Host: trivoxgaming-host.indevs.in',
                                'http://127.0.0.1:8080/healthz'):
                print('Panel health check passed on EC2 loopback.')
                break
        except subprocess.CalledProcessError:
            pass
        time.sleep(1)
    else:
        sys.exit('Panel not healthy. Check /var/log/trivox/panel.log and journalctl -u trivox.')
    run('/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl',
        '-a','fetch-config','-m','ec2','-c','file:/etc/trivox/cloudwatch.json','-s')
    print('Next check the Cloudflare route and configure the connector. Test backups before scheduling.')
if __name__=='__main__':
    main()
