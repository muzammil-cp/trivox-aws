# Trivox on AWS | Deployment and recovery guide

**Approval comes first.** Submit the proposal PDF under your own name. Wait for the reviewer to approve this project, confirm permission to use the AWS account and agree on a spending limit before provisioning anything. This guide describes a proposed student lab. It does not certify a live deployment.

For a fresh install, build `trivox_aws.zip` from the reviewed source using `python tools/package_release.py`. Check it with `python tests/check_setup.py trivox_aws.zip` before uploading it to CloudShell. The pipeline builds its own ZIP on subsequent releases.

**Login and updates.** A fresh AWS installation prompts for a password for **labadmin**. An application update keeps the existing accounts in /srv/trivox. Local accounts and passwords are excluded from the ZIP. For a separate local test, stop the local panel, run `python tools/admin.py admin` from the extracted project and choose a password of at least 12 characters. This command resets the password if that account exists.

**Check the running version.** Open File Manager and look for **+ New** and **Move Selected**. If they are missing, verify the running project directory and reload the dashboard. On AWS, run the host checks in this guide to compare the deployed files and served JavaScript with the release.

## 1. Choose the right procedure

| Starting point | Procedure |
| --- | --- |
| No stack, or a verified empty new EC2 host | Follow sections 2 through 12. |
| Existing healthy host installed from this release | Verify sections 6 through 9, then add the delivery stack. Do not format disks or reinstall. |
| Earlier version, missing update script, wrong mount, existing data, or failed install | Stop before changing the host. See section 13. |
| Routine application change with working delivery | Use section 11. Leave the infrastructure and tunnel in place. |

The fixed target is **Asia Pacific (Mumbai), ap-south-1**, with stack `trivox-capstone` and a separate delivery stack `trivox-delivery`. The initial plan uses `ap-south-1a`, one Linux x86-64 `t3.small` and two 20 GiB gp3 volumes. Use a dedicated lab account or check existing resources and quotas carefully. A single host can be offline during a backup, update, reboot or failure.

| Location | Contents and ownership |
| --- | --- |
| `/opt/trivox` | Active application, tests and virtual environment. After a pipeline update this is a link to a release directory. |
| `/opt/trivox-releases` | Staged and previous code versions on the root disk. |
| `/srv/trivox` | Separate encrypted XFS volume with project quotas. Contains `database.db`, `users/` and `user_servers/`. |
| `/etc/trivox` | Panel secret, volume ID, backup configuration, CloudWatch configuration and tunnel token. Keep a separate encrypted recovery copy under operator control. |
| Private S3 | Backups, staged releases, audit records and a separate pipeline artifact bucket. |
| Private ECR | Two runtime images per release. Python serves both HTML and Python projects. |

The domain is `trivoxgaming-host.indevs.in`. Confirm you control it and its Cloudflare zone. If you cannot use this hostname, stop and prepare a consistent domain change across the application, service checks, scripts and templates before installation. A DNS change alone is insufficient. Use only trusted classroom websites because paths under one hostname share a browser origin. Do not accept arbitrary public deployments on this pilot.

## 2. Confirm readiness and costs

- Use an authorized IAM role with MFA. Keep account root credentials, AWS keys, GitHub tokens, student passwords and Cloudflare tokens out of chat, Git and shell history.
- Review Billing and Cost Management, the Free Tier plan, actual credits and expiration. New eligible customers may earn up to USD 200. No balance is assumed. Check whether the account plan permits every selected resource.
- Budget example for 730 hours in Mumbai, before credits and taxes. Linux t3.small at USD 0.0224 per hour is about USD 16.35, 40 GB gp3 at 0.0912 is about USD 3.65, and one IPv4 address at 0.005 is USD 3.65. **Base estimate is USD 23.65 per month**. Add image storage and scans, S3 objects and requests, CloudWatch, CloudTrail, transfer, excess CPU credits, build and pipeline minutes. A USD 30 account budget alerts at 50%, 80% and 100%. It cannot stop spending.
- Count both the test and deploy CodeBuild jobs. The deployment job waits for SSM and uses billed time. Review [CodeBuild and the Free Tier](https://aws.amazon.com/free/devops/), [CodePipeline pricing](https://aws.amazon.com/codepipeline/pricing/), [credit rules](https://aws.amazon.com/free/free-tier-faqs/) and [AWS Pricing Calculator](https://calculator.aws/). Export backups before credits expire.
- Confirm your AWS administrator allows IAM role creation and pass-role, CloudFormation, SSM sessions, EBS, budget and CloudTrail setup and the delivery services. Check for an existing trail or budget and duplicate costs. Use separate permissions for the infrastructure operator and release approver.

## 3. Stage and check the source in AWS CloudShell

Use the Mumbai console and open CloudShell. Upload the original ZIP through **Actions → Upload file**. Use a clean working directory. The command blocks below are Bash unless indicated. Stop on errors. Do not keep executing later blocks when an earlier check failed.

```bash
export AWS_REGION=ap-south-1 AWS_DEFAULT_REGION=ap-south-1 AWS_PAGER=""
aws sts get-caller-identity
cd "$HOME"
sha256sum trivox_aws.zip
mkdir "$HOME/trivox_aws" && cd "$HOME/trivox_aws" || exit 1
unzip -q "$HOME/trivox_aws.zip" && sha256sum -c RELEASE.sha256 || exit 1
aws cloudformation validate-template --template-body file://deploy/cloudformation.json --query Capabilities
aws cloudformation validate-template --template-body file://deploy/pipeline.yml --query Capabilities
python3 deploy/cloudshell.py check
```

Compare the ZIP checksum with the supplied checksum before extracting if available. Confirm you recognize the account. The expected exception for a first install is **Stack absent in ap-south-1**. Access denied or missing credentials are different errors. Resolve them before proceeding. Check for old EC2 instances, retained volumes and buckets before planning a new stack.

## 4. Create or verify the infrastructure

**CloudShell, only if the stack is absent and the account is correct**

```bash
cd "$HOME/trivox_aws"
python3 deploy/cloudshell.py plan-new
```

Enter a real alert email you control at the prompt. In **CloudFormation → trivox-capstone → Change sets**, review the resource list, IAM roles, cost and retention policies. Execute the reviewed change set only after authorization. Wait for `CREATE_COMPLETE`. A stack in `REVIEW_IN_PROGRESS` already has a pending plan. Do not create another.

**CloudShell, for a completed stack**

```bash
cd "$HOME/trivox_aws"
python3 deploy/cloudshell.py check
```

Confirm the SNS subscription from your inbox. If the stack contains the old placeholder email, use `python3 deploy/cloudshell.py plan-email` and review the changes to SNS and the budget. Reject any unintended host, disk, network or bucket replacement. A refreshed Amazon Linux image parameter can trigger a replacement. Make this check for every infrastructure update. The daily backup rule is initially disabled. The backup alarm can report missing data before the first test.

## 5. Install once on a fresh EC2 host

**CloudShell**

```bash
cd "$HOME/trivox_aws"
python3 deploy/cloudshell.py stage --zip "$HOME/trivox_aws.zip"
```

This checks the attached volume and copies the release to the private bucket. It prints a command block using the actual instance, volume and checksum. Open that instance in **EC2 → Connect → Session Manager**. If unavailable, check instance status, profile, SSM Agent and outbound connectivity. Do not open SSH or public application ports.

**EC2 Session Manager**

```bash
sudo -i
```

Paste the generated export and download block in this root session. It ends with `lsblk`. Check the archive's SHA-256 result. Stay in the same shell and run the following.

```bash
cd "/root/$SHA" && sha256sum -c RELEASE.sha256
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,SERIAL
printf '%s\n' "$DATA_VOLUME" "$BACKUP_BUCKET" "$LOG_GROUP"
```

**Disk safety check.** Match the stack output `DataVolumeId` to the EBS console, the exact instance and the secondary attachment `/dev/sdf`. Match the NVMe serial ignoring the hyphen in `vol-`. Both disks can have the same size. Identify and exclude the root disk. Do not format an existing, mounted, ambiguous or previously used volume.

For a confirmed new, empty data disk only, have the operator run this interactive command and personally confirm the matching ID when prompted. Formatting destroys data.

```bash
python3 deploy/mount-data.py
findmnt --mountpoint /srv/trivox
ls -la /srv/trivox
```

Require XFS and `prjquota` or `pquota`. If already mounted, skip the mount helper. If it contains application data, or `/opt/trivox` or `/etc/trivox` already exists, do not run the next command. Never delete files to make an installer retry pass.

**EC2 root, fresh empty installation only**

```bash
cd "/root/$SHA"
python3 deploy/first-install.py
```

Enter the unique password for `labadmin` privately twice. The installer creates the service account, builds and verifies two pinned images, installs network and quota controls, creates the panel secret, starts the panel and configures CloudWatch Agent. It needs outbound access to package repositories and Docker Hub.

## 6. Verify the host and attach the public domain

**EC2 root**

```bash
cd /opt/trivox
systemctl is-active docker trivox-firewall trivox amazon-cloudwatch-agent
findmnt -o SOURCE,FSTYPE,OPTIONS --mountpoint /srv/trivox
curl -fsS -H 'Host: trivoxgaming-host.indevs.in' http://127.0.0.1:8080/healthz
sudo -u trivox /opt/trivox/.venv/bin/python tests/check_runtimes.py --docker
```

Expect four active services, a healthy JSON response, two matching runtime images and successful runtime checks. The runtime check uses disposable accounts, a temporary database and a test network. It substitutes quota and statistics calls. Test real quotas on this EC2 host separately.

1. In Cloudflare, use the dedicated remotely managed tunnel for the approved hostname. Configure its published application route to HTTP at `127.0.0.1:8080`. Keep the original host header. Route the entire hostname, including `/web/*`. Do not add a path rewrite.
2. Bypass edge caching for the panel and hosted sites during testing. Avoid a competing DNS record or a connector on another computer serving an older copy. Do not disable an existing connector without checking its users and planning the cutover.
3. On EC2, for a new connector only, run the command below. Enter only the token at the hidden prompt. Never put the token into a command, chat, screenshot or repository. Check the [Cloudflare tunnel guidance](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/remote-tunnel-permissions/).

```bash
bash /opt/trivox/deploy/connect-tunnel.sh
systemctl is-active trivox-tunnel
bash /opt/trivox/deploy/verify-host.sh
```

Confirm the connector is healthy and open [the public login](https://trivoxgaming-host.indevs.in/login) from a second device. A push should keep this hostname and the existing connector. Routine releases do not run the tunnel installer.

## 7. Verify hosting with your own projects

1. Sign in as `labadmin`. Create separate non-admin test accounts with unique passwords, modest quotas and different server assignments. Use your own projects. The default startup files are `index.html` for HTML, `main.py` for Python and `index.js` for Node.js.
2. In **File Manager**, choose **+ New → Folder**, name a temporary folder and press Enter. Open it and use **+ New → File** to create `notes` and `sample.html`. Check that `notes.txt` and `sample.html` appear and that a duplicate name is rejected. Select both files and use **Move Selected → Up one level → Move here**.
3. Upload the project ZIP and choose **Unzip**. If the files are inside a wrapper folder, move the entry file and its assets together to the workspace root. In **Startup**, confirm the runtime, entry file and assigned port. Save and choose **Console → Start**.
4. Open the public URL shown in the dashboard from another device. Check the expected content, assets and navigation. Confirm each account can manage only its own workspace, and test quotas and suspension on a test account.
5. On EC2, run `bash /opt/trivox/deploy/verify-host.sh` as root. Repeat these checks after a release with the same accounts and URLs.

## 8. Verify backup, restore and alerts before automation

Announce a maintenance window. The backup script stops the panel and hosted containers for a consistent copy and starts the panel again. It covers the database and named workspace directories. It excludes root configuration and secrets. Preserve those separately in an encrypted operator-controlled backup. Check free space, including space for temporary archives on the root volume.

**EC2 root**

```bash
cd /opt/trivox
df -h / /srv/trivox
bash deploy/backup.sh
tail -n 15 /var/log/trivox/backup.log
source /etc/trivox/backup.env
aws s3 ls "s3://$BACKUP_BUCKET/backups/" --region "$AWS_REGION"
```

Select the exact timestamped archive created by this run. Enter its filename below. Restore only into a new temporary directory. Never point this test at `/srv/trivox`.

```bash
read -rp 'Backup filename including .tar.gz: ' ARCHIVE
CHECK=$(mktemp -d /var/tmp/trivox-restore.XXXXXX)
aws s3 cp "s3://$BACKUP_BUCKET/backups/$ARCHIVE" "$CHECK/test.tar.gz" --region "$AWS_REGION" &&
/opt/trivox/.venv/bin/python /opt/trivox/tools/backup.py restore "$CHECK/test.tar.gz" "$CHECK/restored"
printf 'Inspect the protected restore at %s\n' "$CHECK"
```

Confirm database integrity and sample assets. Restored servers are deliberately stopped. Securely remove only this test copy after reviewing its exact path. If the backup rejects links, review the reported workspace and rebuild any generated dependencies safely. A failed backup must block deployment.

In CloudWatch verify the `/trivox/trivox-capstone` log group, CPU, instance status, memory and disk metrics, and `Trivox / BackupSuccess`. Check SNS confirmation and test an alert with authorization. Inspect CloudTrail delivery and the budget recipients.

**CloudShell, after restore succeeds**

```bash
cd "$HOME/trivox_aws"
python3 deploy/cloudshell.py plan-backups
```

Execute only the reviewed change to the backup schedule. Confirm the daily EventBridge rule, then verify the next SSM command and S3 object. A stopped EC2 host cannot perform scheduled backups. The supplied bucket expires current backup and release objects after 14 days, audit objects after 30 days and noncurrent versions after 7 days. Recheck your retention requirements.

## 9. Publish the source privately on GitHub

Use an empty private repository you own. Work from the reviewed project root containing `buildspec.yml` and `deploy/pipeline.yml`. Push the source files directly. Keep personal documents and release archives outside Git.

**Local Git Bash with Git installed, in the clean project root**

```bash
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || git init -b main
git add .gitattributes .gitignore AWS_DEPLOYMENT.md buildspec.yml requirements.txt *.py deploy static templates tests tools
git diff --cached --stat
git status --short
```

Inspect every staged file. Expect `buildspec.yml`, the `deploy/` directory, tests and application source at the repository root. The release builder regenerates `RELEASE.sha256`. Never commit real database files, student uploads, environment secrets, credentials or tunnel tokens. After approving the exact destination, use your own GitHub URL.

```bash
read -rp 'GitHub owner/repository: ' REPO
git remote add origin "https://github.com/$REPO.git"
git commit -m "Add Trivox AWS hosting and tested delivery pipeline"
git push -u origin main
```

Use the normal GitHub sign-in flow. Protect `main` and review every change, especially deployment scripts, package dependencies and Dockerfiles. A trusted merged commit can execute code on the host. Do not run unreviewed pull requests in the privileged build project.

## 10. Connect GitHub and provision the delivery stack

In the Mumbai AWS console go to **Developer Tools → Settings → Connections**. Create a GitHub connection, authorize the GitHub App for just this repository and finish the pending connection. Require `AVAILABLE`. Copy its ARN. See [AWS GitHub connections](https://docs.aws.amazon.com/codepipeline/latest/userguide/connections-github.html).

**CloudShell, with the reviewed ZIP contents and the same AWS account as the host**

```bash
cd "$HOME/trivox_aws"
export AWS_REGION=ap-south-1 AWS_DEFAULT_REGION=ap-south-1 AWS_PAGER=""
aws sts get-caller-identity
python3 deploy/cloudshell.py check
read -rp 'GitHub owner/repository, matching case: ' REPO
read -rp 'Available GitHub connection ARN: ' CONNECTION
aws codeconnections get-connection --connection-arn "$CONNECTION" --query 'Connection.[ConnectionStatus,ProviderType]'
HOST_ID=$(aws cloudformation describe-stack-resource --stack-name trivox-capstone --logical-resource-id Host --query StackResourceDetail.PhysicalResourceId --output text)
ROLE=$(aws cloudformation describe-stack-resource --stack-name trivox-capstone --logical-resource-id HostRole --query StackResourceDetail.PhysicalResourceId --output text)
BUCKET=$(aws cloudformation describe-stack-resource --stack-name trivox-capstone --logical-resource-id Storage --query StackResourceDetail.PhysicalResourceId --output text)
aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$HOST_ID" --query 'InstanceInformationList[].[InstanceId,PingStatus,AgentVersion]'
printf 'Host %s, role %s, bucket %s\n' "$HOST_ID" "$ROLE" "$BUCKET"
```

Require the correct host, matching role and bucket, an online current SSM Agent with environment variable interpolation support, a healthy public domain, a tested backup and `/opt/trivox/deploy/update.py` already installed. Verify the recorded `DATA_VOLUME` in `/etc/trivox/backup.env` against the mounted volume. If this is an older host, see section 13. Only then prepare the delivery change set.

```bash
aws cloudformation deploy --region ap-south-1 --stack-name trivox-delivery \
  --template-file deploy/pipeline.yml --capabilities CAPABILITY_IAM \
  --parameter-overrides "ConnectionArn=$CONNECTION" "Repository=$REPO" \
    "InstanceId=$HOST_ID" "HostRole=$ROLE" "ReleaseBucket=$BUCKET" RequireApproval=yes \
  --no-execute-changeset
```

Review the delivery stack. It creates a V2 pipeline, two CodeBuild projects, limited roles, a private artifact bucket, an immutable-tag ECR repository, a narrowly scoped EC2 pull policy and a single-purpose SSM document. It should contain no replacement EC2 instance, disk or tunnel. Execute the reviewed plan only with approval. Review the first source revision immediately because pipeline creation can start a build.

## 11. Release and verify a change

1. Make one harmless visible change in a branch. Review and merge to `main`. CodeConnections triggers the queued pipeline.
2. CodeBuild installs dependencies, runs unit, Node and hosting tests, packages the source and checks all three runtimes in Docker using temporary uploads. It uploads a checksum-addressed ZIP to the release prefix and publishes both images to ECR using unique tags. The release metadata records the image digests. A failed test must prevent publishing.
3. Check the commit, test logs, image scan findings, backup status, disk capacity and maintenance window. Approve **Review → ApproveUpdate** only when these checks are satisfactory. The default approval stage is intentional.
4. A second CodeBuild project passes only validated digests to the update document. It waits for SSM. The host checks the volume, stages dependencies and pulls images before stopping the panel. It saves a consistent pre-release backup, switches the application directory and local image tags, then checks login, database integrity, accounts, assignments, running sites and local/public health.
5. During restart, the panel and sites can be unavailable. The panel begins resuming previously running sites after a startup delay. After success, repeat section 7 with an existing account and the same URLs. Confirm the old uploaded assets are still present. Review the SSM command, CloudWatch logs and pipeline result.
6. Rehearse a failure on a disposable copy first. Only after recovery succeeds and your reviewer allows automatic deployment, repeat the delivery plan in section 10 with `RequireApproval=no` using the same parameters. Review and execute that pipeline-only change. Future approved merges will then deploy without a manual stage. Keep infrastructure changes outside this flow.

GitHub changes do not re-provision EC2. The AWS delivery template and fixed deployment job need a separate reviewed stack update when changed. Host services, quotas, firewall and secret configuration also require separate maintenance. The routine updater refuses changes to key host configuration files. Avoid destructive database migrations. The rollback restores code and image tags, not a previous database snapshot.

## 12. Reproduce checks locally

Use Python 3.12, Node.js 22, a Linux/amd64 Docker engine, and a clean working copy. Run commands from the root with a virtual environment activated. Run `python tests/check_runtimes.py` for a local check without Docker. Local tests use temporary accounts. They simulate public HTTPS forwarding, quota configuration and statistics. The Linux rollback test uses real directory switches and simulated service calls.

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests
python tests/check_one_host.py
node tests/test_hosted_node.cjs
node tests/test_public_links.cjs
python tools/package_release.py
python tests/check_setup.py trivox_aws.zip
docker build --pull -f deploy/containers/Dockerfile.python -t trivox-python:capstone deploy/containers
docker build --pull -f deploy/containers/Dockerfile.node -t trivox-node:capstone deploy/containers
python deploy/verify_images.py
python tests/check_runtimes.py --docker
```

Optional template validation with `cfn-lint -r ap-south-1 -t deploy/cloudformation.json deploy/pipeline.yml`. Rebuilding uses the explicit file list in `tools/package_release.py`. Add any new source files there. Update pinned runtime digests only after testing a new base image.

## 13. Recovery, maintenance and assessment

| Symptom | Response |
| --- | --- |
| Existing deployment predates this release | Do not run first-install or mount-data. Inventory the host, take and test a backup, preserve configuration, and review a migration on a disposable copy. This pipeline requires the supplied updater and verified volume record. |
| Build failed | Review the first failed test, ECR permissions, repository limits, disk and Docker log. No release approval until fixed. |
| SSM or pipeline timeout | Check command history and the actual host state before retrying. Never start a second release during an unresolved deployment. |
| Unhealthy release | The updater attempts to switch back on a caught error. Check service logs, current application path, prior images and the saved backup. If rollback fails, stop the rollout and restore under operator supervision. A power loss can require manual recovery. |
| Missing users, login issues or wrong disk | Stop writes. Confirm the volume serial and `/srv/trivox/database.db`, ownership, configuration and original panel secret. Never initialize an empty replacement database. |
| Public site offline | Check host health, the connector, tunnel route, DNS and origin host header. Check the public URL in section 7. Inspect the student console, assigned port, startup file and quota. |
| Restoration after host loss | Reattach the verified volume in its Availability Zone or restore into a new empty location. Recover secrets separately. Reapply ownership, quota controls and host configuration. The restore tool leaves workloads stopped. Check each site before reopening access. |

Check free space under `/opt/trivox-releases` and Docker storage regularly. Retain a known-good version. Review older releases individually under change control. The ECR policy retains the 20 most recent images. Clean up unused lab resources after approval, including retained volumes, buckets, object versions, images and unused connectors. Stopping the instance takes sites offline and does not remove storage charges.

Collect assessment evidence only after deployment. Include the approved proposal, reviewed stack resources, network rules, live hosting checks, a denied cross-user action, pre/post-release login and media checks, successful pipeline run, alarm delivery, backup and isolated restore. Redact sensitive details and label local results separately.

Reference documentation includes [CodePipeline source events](https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-CodestarConnectionSource.html), [CodeBuild runtimes](https://docs.aws.amazon.com/codebuild/latest/userguide/available-runtimes.html), [SSM document parameters](https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-syntax-data-elements-parameters.html), [EC2 pricing](https://instances.usage.ai/aws/ec2/t3.small/), [gp3 pricing](https://clowdey.ai/aws-bill/ec2/ebs-volumeusage-gp3/) and [IPv4 pricing](https://aws.amazon.com/vpc/pricing/).
