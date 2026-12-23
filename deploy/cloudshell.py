"""Run in AWS CloudShell after project approval. Never executes a change set."""
from pathlib import Path
import argparse, hashlib, json, os, re, shlex, subprocess, sys, zipfile

BASE = Path(__file__).resolve().parents[1]
REGION = 'ap-south-1'
STACK = 'trivox-capstone'
NAME = 'trivox_aws.zip'
TEMPLATE = BASE/'deploy/cloudformation.json'
PLACEHOLDER = 'your-email@gmail.com'

def aws(*args, capture=True):
    cmd = ['aws', '--region', REGION, '--no-cli-pager', *args]
    if not capture:
        subprocess.run(cmd,check=True)
        return
    return json.loads(subprocess.check_output(cmd+['--output','json'],text=True))

def inspect_stack():
    cmd = ['aws','--region',REGION,'--no-cli-pager','cloudformation','describe-stacks',
           '--stack-name', STACK, '--output','json']
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode:
        if 'ValidationError' in proc.stderr and 'Stack with id '+STACK+' does not exist' in proc.stderr:
            return None
        sys.exit(proc.stderr.strip() or 'Could not verify stack status. Check identity and permissions.')
    return json.loads(proc.stdout)['Stacks'][0]

def check(stack=None):
    s = stack if stack is not None else aws('cloudformation','describe-stacks','--stack-name',STACK)['Stacks'][0]
    if s['StackStatus']=='REVIEW_IN_PROGRESS':
        sys.exit('A change set is waiting for review. Open CloudFormation > trivox-capstone > Change sets. Review the existing plan before execution.')
    params = {v['ParameterKey']:v['ParameterValue'] for v in s['Parameters']}
    out = {v['OutputKey']:v['OutputValue'] for v in s.get('Outputs',[])}
    print(STACK, s['StackStatus'], REGION)
    if s['StackStatus'] not in ('CREATE_COMPLETE','UPDATE_COMPLETE','UPDATE_ROLLBACK_COMPLETE'):
        sys.exit('Wait for completion or resolve stack events before proceeding.')
    for key in ('InstanceId','BackupBucket','DataVolumeId','LogGroup','BackupDocument','BackupRule','AlertTopic'):
        print(key, out[key])
    print('Alert email',params['Email'], ' | Backup schedule',params['BackupScheduleState'])
    if params['Email'].lower()==PLACEHOLDER:
        print('WARNING: placeholder email still configured. Use plan-email before staging.')
    return params, out

def stage(path):
    params, out=check()
    if params['Email'].lower()==PLACEHOLDER:
        sys.exit('Correct the email parameter, confirm SNS, then rerun stage.')
    if not path.is_file():
        sys.exit('Use --zip followed by the path of the original ZIP you uploaded.')
    with zipfile.ZipFile(path) as z:
        if z.testzip() or z.read('deploy/cloudshell.py')!=Path(__file__).read_bytes():
            sys.exit('Release and extracted script do not match.')
    volume=out['DataVolumeId']
    instance=out['InstanceId']
    v = aws('ec2','describe-volumes','--volume-ids',volume)['Volumes'][0]
    if not any(a['InstanceId']==instance and a['Device']=='/dev/sdf' and a['State']=='attached' for a in v['Attachments']):
        sys.exit('Stack data attachment could not be verified. Do not format a disk.')
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    url='s3://'+out['BackupBucket']+'/backups/releases/'+digest+'.zip'
    aws('s3','cp',str(path),url,'--sse','AES256',capture=False)
    print('Open EC2 > Instances >', instance, '> Connect > Session Manager. Run sudo -i first.')
    print('Then paste this entire block in that root shell. It only stages and verifies the ZIP.')
    print('export AWS_REGION='+REGION)
    for k,v in [('DATA_VOLUME',volume),('BACKUP_BUCKET',out['BackupBucket']),('LOG_GROUP',out['LogGroup']),
                ('PROJECT',STACK),('RELEASE',url),('SHA',digest)]:
        print('export '+k+'='+shlex.quote(v))
    print('aws s3 cp "$RELEASE" "/root/$SHA.zip" --region "$AWS_REGION" && \\')
    print('echo "$SHA  /root/$SHA.zip" | sha256sum --check - && \\')
    print('mkdir -m 700 "/root/$SHA" && python3 -m zipfile -e "/root/$SHA.zip" "/root/$SHA" && \\')
    print('cd "/root/$SHA" && lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINTS,SERIAL')

def plan(action):
    args=['cloudformation','deploy','--stack-name',STACK,'--capabilities','CAPABILITY_IAM','--no-execute-changeset']
    if action=='plan-new':
        email=email_input()
        args+=['--template-file',str(TEMPLATE),'--parameter-overrides','Email='+email,
               'AvailabilityZone=ap-south-1a','InstanceType=t3.small','MonthlyBudget=30','BackupScheduleState=DISABLED']
    else:
        params,_=check()
        template=aws('cloudformation','get-template','--stack-name',STACK,'--template-stage','Original')['TemplateBody']
        if isinstance(template,str): template=json.loads(template)
        if action=='plan-email':
            email=email_input()
            if email==params['Email']:
                sys.exit('Email already matches. Check SNS confirmation in the console.')
            # Notification changes can replace a named budget. Give the replacement a new name.
            budget=template['Resources']['Budget']['Properties']['Budget']
            suffix=hashlib.sha256(email.encode()).hexdigest()[:8]
            budget['BudgetName']={'Fn::Sub':'${AWS::StackName}-account-budget-'+suffix}
            override='Email='+email
        else:
            if params['Email'].lower()==PLACEHOLDER:
                sys.exit('Fix email before enabling alarms and backups.')
            override='BackupScheduleState=ENABLED'
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            current=Path(t)/'change.json'
            current.write_text(json.dumps(template),encoding='utf8')
            aws(*args,'--template-file',str(current),'--parameter-overrides',override,capture=False)
        return
    aws(*args,capture=False)

def email_input():
    email=input('Real alert email you control: ').strip()
    if email.lower()==PLACEHOLDER or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email):
        sys.exit('Invalid or placeholder address.')
    return email

def main():
    p=argparse.ArgumentParser()
    p.add_argument('action', choices=['check','stage','plan-email','plan-new','plan-backups'])
    p.add_argument('--zip', type=Path,default=Path.home()/NAME)
    args=p.parse_args()
    print('AWS account',aws('sts','get-caller-identity')['Account'])
    current = inspect_stack()
    if args.action=='plan-new' and current is not None:
        sys.exit('Stack already exists: '+current['StackStatus']+'. Review it in CloudFormation. No new plan was submitted.')
    if current is None and args.action!='plan-new':
        sys.exit('Stack absent in ap-south-1. Confirm this account, then use plan-new only for a fresh stack.')
    if args.action=='check':
        check(current)
    elif args.action=='stage':
        stage(args.zip)
    else:
        plan(args.action)
        print('Review CloudFormation > Change sets. This script did not execute changes.')
if __name__=='__main__':
    main()
