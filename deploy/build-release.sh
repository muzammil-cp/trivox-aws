#!/bin/bash
# CodeBuild only. The build role can publish but cannot send SSM commands.
set -euo pipefail
umask 022
export PATH=/tmp/trivox-ci/bin:$PATH
cd "${CODEBUILD_SRC_DIR:?}"
[[ "$AWS_DEFAULT_REGION" = ap-south-1 ]]
[[ "$RUNTIME_REPO" =~ ^[0-9]{12}\.dkr\.ecr\.ap-south-1\.amazonaws\.com/[a-z0-9_-]+$ ]]
[[ "$RELEASE_BUCKET" =~ ^[a-z0-9-]+$ ]]
build="${CODEBUILD_BUILD_ID##*:}"
[[ "$build" =~ ^[0-9a-f-]{36}$ ]]
python -m unittest discover -s tests
python tests/check_one_host.py
node tests/test_hosted_node.cjs
node tests/test_public_links.cjs
python tools/package_release.py
python tests/check_setup.py trivox_aws.zip
for runtime in python node; do
    docker build --pull -t "trivox-$runtime:capstone" -f "deploy/containers/Dockerfile.$runtime" deploy/containers
done
python tests/check_runtimes.py --docker

# Publish only after every test has passed. Each build has distinct immutable tags.
aws ecr get-login-password | docker login --username AWS --password-stdin "${RUNTIME_REPO%%/*}"
for runtime in python node; do
    docker tag "trivox-$runtime:capstone" "$RUNTIME_REPO:$runtime-$build"
    docker push "$RUNTIME_REPO:$runtime-$build"
done
docker logout "${RUNTIME_REPO%%/*}"
python - <<'PY'
from pathlib import Path
import hashlib, json, os, re, subprocess
repo = os.environ['RUNTIME_REPO'].split('/', 1)[1]
build = os.environ['CODEBUILD_BUILD_ID'].split(':')[-1]
sha = hashlib.sha256(Path('trivox_aws.zip').read_bytes()).hexdigest()
meta = {'ReleaseSha': sha, 'Commit': os.environ.get('CODEBUILD_RESOLVED_SOURCE_VERSION', '')}
for runtime in ['python','node']:
    digest = subprocess.check_output(['aws','ecr','describe-images','--repository-name',repo,
             '--image-ids',f'imageTag={runtime}-{build}','--query','imageDetails[0].imageDigest','--output','text'],text=True).strip()
    if not re.fullmatch(r'sha256:[a-f0-9]{64}',digest):
        raise SystemExit('Missing image digest')
    meta[runtime.title()+'Sha'] = digest
subprocess.run(['aws','s3','cp','trivox_aws.zip',f"s3://{os.environ['RELEASE_BUCKET']}/backups/releases/{sha}.zip",
                '--sse','AES256'],check=True)
Path('release.json').write_text(json.dumps(meta))
print(meta)
PY
