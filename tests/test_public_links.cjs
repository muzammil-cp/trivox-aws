'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const src = fs.readFileSync(path.join(__dirname,'../static/js/app.js'),'utf8');
const ctx = vm.createContext({window:{location:{origin:'https://wrong.invalid'}}});
vm.runInContext(src.slice(src.indexOf('function syncCloudflareBaseUrl('),src.indexOf('function updateDashboardPublicLink(')), ctx);
const host = 'https://trivoxgaming-host.indevs.in';
ctx.syncCloudflareBaseUrl(host + '/web/5003/');
for (const n of [5003,5004,'5075',65535]) {
  const v = ctx.buildPublicWebsiteUrls(n);
  assert.strictEqual(v.hrefUrl, host + '/web/' + n + '/');
  assert.strictEqual(v.displayUrl, v.hrefUrl);
}
for (const n of [8080,0,65536,1023,null,'NaN']) assert.strictEqual(ctx.buildPublicWebsiteUrls(n).hrefUrl,'#');
console.log('PASS: dashboard link and copy target follow the assigned port.');
