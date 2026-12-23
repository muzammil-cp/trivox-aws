const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const [, , runtime, entry, requirements, extras] = process.argv;
const target = fs.realpathSync(path.resolve('/workspace', entry));
if (runtime !== 'nodejs' || !target.startsWith('/workspace/')) throw Error('Invalid runtime or entry');
if (requirements && requirements !== 'package.json') throw Error('Node uses package.json');
process.env.npm_config_cache = '/workspace/.npm';
if (fs.existsSync('/workspace/package.json')) {
  const r = cp.spawnSync('npm', ['install', '--no-audit', '--no-fund'], {stdio:'inherit'});
  if (r.status !== 0) process.exit(r.status || 1);
}
const packages = (extras || '').split(/\s+/).filter(Boolean);
if (packages.some(p => p.startsWith('-'))) throw Error('Package options are not supported');
if (packages.length) {
  const r = cp.spawnSync('npm', ['install', '--no-audit', '--no-fund', ...packages], {stdio:'inherit'});
  if (r.status !== 0) process.exit(r.status || 1);
}
const child = cp.spawn(process.execPath, ['--require', '/opt/hosted_node.cjs', target], {stdio:'inherit'});
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => child.kill(signal));
child.on('exit', code => process.exit(code || 0));
