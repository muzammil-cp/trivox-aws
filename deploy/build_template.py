"""Generate the reviewable CloudFormation JSON. Does not call AWS."""
import json
from pathlib import Path

ref = lambda key: {'Ref': key}
sub = lambda value: {'Fn::Sub': value}
att = lambda key, value: {'Fn::GetAtt': [key, value]}
R = {}
def resource(name, kind, properties, **options):
    R[name] = {'Type': 'AWS::' + kind, 'Properties': properties, **options}
def role(principal, statements, managed=None):
    value = {'AssumeRolePolicyDocument': {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Principal': {'Service': principal}, 'Action': 'sts:AssumeRole'}]},
        'Policies': [{'PolicyName': 'ProjectAccess', 'PolicyDocument': {'Version': '2012-10-17', 'Statement': statements}}]}
    if managed: value['ManagedPolicyArns'] = managed
    return value
def allow(actions, resources, **extra):
    return {'Effect': 'Allow', 'Action': actions, 'Resource': resources, **extra}
tags = [{'Key': 'Project', 'Value': ref('AWS::StackName')}]
resource('VPC', 'EC2::VPC', {'CidrBlock':'10.42.0.0/16', 'EnableDnsSupport':True, 'EnableDnsHostnames':True, 'Tags':tags})
resource('Gateway', 'EC2::InternetGateway', {'Tags':tags})
resource('GatewayAttachment', 'EC2::VPCGatewayAttachment', {'VpcId':ref('VPC'),'InternetGatewayId':ref('Gateway')})
resource('Subnet', 'EC2::Subnet', {'VpcId':ref('VPC'),'CidrBlock':'10.42.1.0/24','AvailabilityZone':ref('AvailabilityZone'),'MapPublicIpOnLaunch':True,'Tags':tags})
resource('Routes', 'EC2::RouteTable', {'VpcId':ref('VPC'),'Tags':tags})
resource('InternetRoute', 'EC2::Route', {'RouteTableId':ref('Routes'),'DestinationCidrBlock':'0.0.0.0/0','GatewayId':ref('Gateway')}, DependsOn='GatewayAttachment')
resource('SubnetRoutes','EC2::SubnetRouteTableAssociation',{'SubnetId':ref('Subnet'),'RouteTableId':ref('Routes')})
resource('HostSecurityGroup','EC2::SecurityGroup',{'GroupDescription':'No inbound access; outbound tunnel and AWS APIs','VpcId':ref('VPC'), 'SecurityGroupEgress':[{'IpProtocol':'-1','CidrIp':'0.0.0.0/0'}],'Tags':tags})
resource('Storage','S3::Bucket',{
    'PublicAccessBlockConfiguration':{'BlockPublicAcls':True,'IgnorePublicAcls':True,'BlockPublicPolicy':True,'RestrictPublicBuckets':True},
    'BucketEncryption':{'ServerSideEncryptionConfiguration':[{'ServerSideEncryptionByDefault':{'SSEAlgorithm':'AES256'}}]},
    'VersioningConfiguration':{'Status':'Enabled'},
    'LifecycleConfiguration':{'Rules':[{'Id':'Backups','Status':'Enabled','Prefix':'backups/','ExpirationInDays':14,'NoncurrentVersionExpiration':{'NoncurrentDays':7}},
                                         {'Id':'Audit','Status':'Enabled','Prefix':'audit/','ExpirationInDays':30,'NoncurrentVersionExpiration':{'NoncurrentDays':7}}]},'Tags':tags},DeletionPolicy='Retain',UpdateReplacePolicy='Retain')
resource('StoragePolicy','S3::BucketPolicy',{'Bucket':ref('Storage'),'PolicyDocument':{'Version':'2012-10-17','Statement':[
    {'Effect':'Deny','Principal':'*','Action':'s3:*','Resource':[att('Storage','Arn'),sub('${Storage.Arn}/*')],'Condition':{'Bool':{'aws:SecureTransport':'false'}}},
    {'Effect':'Allow','Principal':{'Service':'cloudtrail.amazonaws.com'},'Action':'s3:GetBucketAcl','Resource':att('Storage','Arn'), 'Condition':{'StringEquals':{'aws:SourceArn':sub('arn:${AWS::Partition}:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/${AWS::StackName}-audit')}}},
    {'Effect':'Allow','Principal':{'Service':'cloudtrail.amazonaws.com'},'Action':'s3:PutObject','Resource':sub('${Storage.Arn}/audit/AWSLogs/${AWS::AccountId}/*'),'Condition':{'StringEquals':{'s3:x-amz-acl':'bucket-owner-full-control','aws:SourceArn':sub('arn:${AWS::Partition}:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/${AWS::StackName}-audit')}}}
]}})
resource('Audit','CloudTrail::Trail',{'TrailName':sub('${AWS::StackName}-audit'),'S3BucketName':ref('Storage'),'S3KeyPrefix':'audit','IsLogging':True,'IsMultiRegionTrail':False,'EnableLogFileValidation':True,'IncludeGlobalServiceEvents':True},DependsOn='StoragePolicy')
resource('Logs','Logs::LogGroup',{'LogGroupName':sub('/trivox/${AWS::StackName}'),'RetentionInDays':7})
resource('HostRole','IAM::Role',role('ec2.amazonaws.com',[
    allow(['s3:PutObject','s3:GetObject'],sub('${Storage.Arn}/backups/*')),
    allow('s3:ListBucket',att('Storage','Arn'),Condition={'StringLike':{'s3:prefix':['backups/*']}}),
    allow(['logs:CreateLogStream','logs:DescribeLogStreams','logs:PutLogEvents'],att('Logs','Arn')),
    allow('cloudwatch:PutMetricData','*',Condition={'StringEquals':{'cloudwatch:namespace':['Trivox','TrivoxHost']}})
], [sub('arn:${AWS::Partition}:iam::aws:policy/AmazonSSMManagedInstanceCore')]))
resource('Profile','IAM::InstanceProfile',{'Roles':[ref('HostRole')]})
resource('Host','EC2::Instance',{'ImageId':ref('ImageId'),'InstanceType':ref('InstanceType'),'SubnetId':ref('Subnet'),'SecurityGroupIds':[ref('HostSecurityGroup')],
    'IamInstanceProfile':ref('Profile'),'MetadataOptions':{'HttpTokens':'required','HttpPutResponseHopLimit':1,'HttpEndpoint':'enabled'},
    'BlockDeviceMappings':[{'DeviceName':'/dev/xvda','Ebs':{'Encrypted':True,'VolumeType':'gp3','VolumeSize':20,'DeleteOnTermination':True}}],
    'Tags':tags,'UserData':{'Fn::Base64':'#!/bin/bash\nset -eu\nsystemctl enable --now amazon-ssm-agent\n'}},DependsOn='InternetRoute')
resource('DataVolume','EC2::Volume',{'AvailabilityZone':ref('AvailabilityZone'),'Encrypted':True,'Size':20,'VolumeType':'gp3','Tags':tags},DeletionPolicy='Retain',UpdateReplacePolicy='Retain')
resource('DataAttachment','EC2::VolumeAttachment',{'InstanceId':ref('Host'),'VolumeId':ref('DataVolume'),'Device':'/dev/sdf'})
resource('Alerts','SNS::Topic',{'Subscription':[{'Protocol':'email','Endpoint':ref('Email')}],'Tags':tags})
resource('BackupDocument','SSM::Document',{'DocumentType':'Command','Content':{'schemaVersion':'2.2','description':'Quiesced Trivox backup with S3 upload and metric','mainSteps':[{'action':'aws:runShellScript','name':'Backup','inputs':{'timeoutSeconds':'3600','runCommand':['/bin/bash /opt/trivox/deploy/backup.sh']}}]}})
resource('ScheduleRole','IAM::Role',role('events.amazonaws.com',[
    allow('ssm:SendCommand',[sub('arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:document/${BackupDocument}'),sub('arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:instance/${Host}')])]))
resource('BackupSchedule','Events::Rule',{'ScheduleExpression':'rate(1 day)','State':ref('BackupScheduleState'),'Targets':[{'Id':'Backup','Arn':sub('arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:document/${BackupDocument}'),'RoleArn':att('ScheduleRole','Arn'),'RunCommandParameters':{'RunCommandTargets':[{'Key':'InstanceIds','Values':[ref('Host')]}]}}]})
def alarm(name, namespace, metric, threshold, period, comparison, dimensions, **extra):
    resource(name,'CloudWatch::Alarm',{'Namespace':namespace,'MetricName':metric,'Statistic':'Average','Period':period,'EvaluationPeriods':1,'Threshold':threshold,'ComparisonOperator':comparison,'Dimensions':dimensions,'AlarmActions':[ref('Alerts')], **extra})
alarm('CPUAlarm','AWS/EC2','CPUUtilization',85,300,'GreaterThanThreshold',[{'Name':'InstanceId','Value':ref('Host')}],TreatMissingData='notBreaching')
alarm('StatusAlarm','AWS/EC2','StatusCheckFailed',0,60,'GreaterThanThreshold',[{'Name':'InstanceId','Value':ref('Host')}],TreatMissingData='notBreaching')
alarm('MemoryAlarm','TrivoxHost','mem_used_percent',85,300,'GreaterThanThreshold',[{'Name':'InstanceId','Value':ref('Host')}],TreatMissingData='notBreaching')
alarm('DiskAlarm','TrivoxHost','disk_used_percent',85,300,'GreaterThanThreshold',[{'Name':'InstanceId','Value':ref('Host')}],TreatMissingData='notBreaching')
alarm('BackupAlarm','Trivox','BackupSuccess',1,86400,'LessThanThreshold',[{'Name':'Project','Value':ref('AWS::StackName')}],TreatMissingData='breaching',Statistic='Minimum')
resource('Budget','Budgets::Budget',{'Budget':{'BudgetName':sub('${AWS::StackName}-account-budget-v2'),'BudgetType':'COST','TimeUnit':'MONTHLY','BudgetLimit':{'Amount':ref('MonthlyBudget'),'Unit':'USD'}},'NotificationsWithSubscribers':[
    {'Notification':{'NotificationType':'ACTUAL','ComparisonOperator':'GREATER_THAN','Threshold':v,'ThresholdType':'PERCENTAGE'},'Subscribers':[{'SubscriptionType':'EMAIL','Address':ref('Email')}]} for v in (50,80,100)]})
template = {'AWSTemplateFormatVersion':'2010-09-09','Description':'Trivox single-host capstone, 12 AWS services. Host setup required; backups disabled initially.',
 'Parameters':{
    'AvailabilityZone':{'Type':'AWS::EC2::AvailabilityZone::Name'},
    'ImageId':{'Type':'AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>','Default':'/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64'},
    'InstanceType':{'Type':'String','Default':'t3.small','AllowedValues':['t3.small','t3.medium']},
    'Email':{'Type':'String','AllowedPattern':r'(?i)^(?!your-email@gmail[.]com$)[^@\s]+@[^@\s]+[.][^@\s]+$','ConstraintDescription':'Enter your real alert email address.'},
    'MonthlyBudget':{'Type':'Number','Default':30,'MinValue':1},
    'BackupScheduleState':{'Type':'String','Default':'DISABLED','AllowedValues':['DISABLED','ENABLED']}
 },'Resources':R,'Outputs':{
    'InstanceId':{'Value':ref('Host')},'DataVolumeId':{'Value':ref('DataVolume')},'BackupBucket':{'Value':ref('Storage')},
    'LogGroup':{'Value':ref('Logs')},'BackupRule':{'Value':ref('BackupSchedule')},'BackupDocument':{'Value':ref('BackupDocument')},'AlertTopic':{'Value':ref('Alerts')}
 }}
Path(__file__).with_name('cloudformation.json').write_bytes((json.dumps(template,indent=2)+'\n').encode('utf-8'))
