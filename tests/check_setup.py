"""Offline tests for volume guards and CLI planning. Does not run AWS or disk commands."""
import contextlib,io,importlib.util,json,zipfile,sys
from pathlib import Path
from unittest.mock import patch

base=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location('candidate',base/'deploy'/(name+'.py'))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

mount=load('mount-data')
disk=dict(name='nvme2n1',serial='vol11111111',type='disk',mountpoints=[None],fstype=None)
assert mount.select([disk],'vol-11111111')==disk
for change in [dict(serial='vol00000000'),dict(children=[{}]),dict(mountpoints=['/']),dict(fstype='ext4'),dict(type='part')]:
    try:
        mount.select([{**disk,**change}],'vol-11111111')
        raise AssertionError('Unsafe volume passed')
    except SystemExit:
        pass
cloud=load('cloudshell')
t=json.loads(cloud.TEMPLATE.read_text())
out=dict(InstanceId='i-11111111',BackupBucket='example-bucket',DataVolumeId='vol-11111111',
         LogGroup='/trivox/trivox-capstone',BackupDocument='demo',BackupRule='demo',AlertTopic='demo')
stack={'StackStatus':'CREATE_COMPLETE','Parameters':[dict(ParameterKey='Email',ParameterValue='lab@example.org'),
       dict(ParameterKey='BackupScheduleState',ParameterValue='DISABLED')],
       'Outputs':[dict(OutputKey=k,OutputValue=v) for k,v in out.items()]}
calls=[]
def fake(*args,capture=True):
    calls.append(args)
    if args[:2]==('cloudformation','describe-stacks'): return {'Stacks':[stack]}
    if args[:2]==('cloudformation','get-template'): return {'TemplateBody':json.loads(json.dumps(t))}
    if args[:2]==('ec2','describe-volumes'): return {'Volumes':[dict(Attachments=[dict(InstanceId='i-11111111',Device='/dev/sdf',State='attached')])]}
    if args[:2]==('cloudformation','deploy'):
        assert '--no-execute-changeset' in args
        plan=json.loads(Path(args[args.index('--template-file')+1]).read_text())
        if args[-1]=='Email=real@example.org':
            assert plan['Resources']['Budget']!=t['Resources']['Budget']
            assert plan['Resources']['Host']==t['Resources']['Host']
        return
    if args[:2]==('s3','cp'): return
    raise AssertionError(args[:2])
buf=io.StringIO()
with contextlib.redirect_stdout(buf),patch.object(cloud,'aws',side_effect=fake),patch('builtins.input',return_value='real@example.org'):
    cloud.plan('plan-new')
    cloud.plan('plan-email')
    cloud.plan('plan-backups')
    if len(sys.argv)>1:
        with zipfile.ZipFile(sys.argv[1]) as release:
            assert release.testzip() is None, 'Damaged release ZIP'
            for name in ('app.py', 'templates/dashboard.html', 'static/js/app.js',
                         'static/js/security.js', 'static/css/style.css',
                         'tools/admin.py', 'deploy/first-install.py', 'deploy/update.py'):
                assert release.read(name) == (base / name).read_bytes(), 'Stale release file: ' + name
            for action in ('Create', 'Move'):
                handler = ('open' + action + 'Dialog').encode()
                assert handler in release.read('templates/dashboard.html')
                assert b'function ' + handler in release.read('static/js/app.js')
                assert ('/api/' + action.lower()).encode() in release.read('app.py')
        cloud.stage(Path(sys.argv[1]))
        assert 'export DATA_VOLUME=vol-11111111' in buf.getvalue()
        assert 'export BACKUP_BUCKET=example-bucket' in buf.getvalue()
        stack['Parameters'][0]['ParameterValue']=cloud.PLACEHOLDER
        try:
            cloud.stage(Path(sys.argv[1]))
            raise AssertionError('Placeholder email accepted')
        except SystemExit:pass
print('PASS: mock AWS plans never execute, data disk safety checks and staging guards.')
