// Included at the root of each unsigned, redacted review archive.
// Authenticate the outer digest before extraction. This cannot authenticate its own inputs.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,readdirSync,lstatSync} from 'node:fs';
const hash=b=>createHash('sha256').update(b).digest('hex');
const git=(kind,body)=>createHash('sha1').update(kind+' '+body.length+'\0').update(body).digest();
const digests=new Map();
let source;
function walk(dir){
  const files=[];
  for(const f of readdirSync(dir||'.')){
    assert.match(f,/^[\w@.+-]+$/);
    const path=dir?dir+'/'+f:f;
    const info=lstatSync(path);
    assert(info.isDirectory()||info.isFile()&&info.nlink===1);
    const key=info.isDirectory()?f+'/':f;
    let mode,id;
    if(info.isDirectory()){
      mode='40000';id=walk(path);
    }else{
      const b=readFileSync(path);
      if(path!=='SHA256SUMS')digests.set(path,hash(b));
      mode=info.mode&0o111?'100755':'100644';
      id=git('blob',b);
    }
    files.push([key,Buffer.concat([Buffer.from(mode+' '+f+'\0'),id])]);
  }
  assert(files.length);
  const id=git('tree',Buffer.concat(files.sort(([a],[b])=>Buffer.compare(Buffer.from(a),Buffer.from(b))).map(a=>a[1])));
  if(dir==='source')source=id.toString('hex');
  return id;
}
walk('');
assert(readFileSync('SHA256SUMS','utf8')===[...digests.keys()].sort().map(f=>digests.get(f)+'  '+f+'\n').join(''),'file set or SHA-256 mismatch');
const e=JSON.parse(readFileSync('evidence.json','utf8'));
assert.equal(e.repository,'sathvikgajula/hybrid_messaging_system');
assert.equal(e.tree,source);
assert.match(e.run,/^[1-9]\d*$/);
assert(Number.isSafeInteger(e.attempt)&&e.attempt>0);
assert.match(e.checkout,/^[a-f0-9]{40}$/);
if(e.event==='push'){
  assert.equal(e.head,e.checkout);assert.equal(e.base,'-');
}else{
  assert.equal(e.event,'pull_request');assert.deepEqual(e.parents,[e.base,e.head]);
}
assert.deepEqual(e.checks.map(c=>c.name),[
  'python-free-product-verify','native-profile (ubuntu-24.04)','native-profile (macos-15)',
  'native-profile (windows-2022)','formal-verification-proverif','ios-mobile-build','android-apk-build'
]);
assert.equal(new Set(e.checks.map(c=>c.id)).size,7);
assert(e.checks.every(c=>c.status==='success'&&Number.isSafeInteger(c.id)&&c.id>0&&c.attempt>0&&c.attempt<=e.attempt));
assert.deepEqual(e.archives.map(a=>a.name),['sealed-product-transport','sealed-ubuntu-24.04-X64','sealed-macos-15-ARM64','sealed-windows-2022-X64','sealed-android-arm64-apk','sealed-offline-grade']);
assert.equal(new Set(e.archives.map(a=>a.id)).size,6);
const digest=/^[a-f0-9]{64}$/;
for(const a of e.archives){assert.match(a.sha256,digest);assert(a.bytes>0);}
if(e.transfer!==null){
  assert.equal(e.transfer.bytes,4294967296);
  assert.match(e.transfer.logSha256,digest);
  for(const key of ['local','network']){
    const n=e.transfer.perProcessPeakKiB[key];
    assert(Number.isSafeInteger(n) && n>0 && n<=32768);
  }
}
assert(Number.isSafeInteger(e.offline.payloadFiles)&&e.offline.payloadFiles>=4);
assert.match(e.offline.payloadSha256,digest);
assert.match(e.offline.image,digest);assert.match(e.offline.repeatImage,digest);
assert.equal(e.offline.repeatPayloadSha256,e.offline.payloadSha256);
assert.equal(e.offline.passed,90);assert.match(e.offline.sha256,digest);assert.match(e.source,digest);
assert.deepEqual(e.cases.map(c=>c.passed),[75,97,90,89,1,41]);
for(const [i,c] of e.cases.entries()){
  assert.equal(c.job,e.checks[[0,1,1,2,2,3][i]].id);
  assert.equal(c.names.length,c.passed);
  assert.equal(new Set(c.names).size,c.passed);
  assert(c.names.includes(['volatile-terminal','media-software-h264','media-software-h264','media-codec-only','media-codec-only','media-capacity-replay'][i]));
}
assert.deepEqual(e.reports.map(t=>t.os+'-'+t.profile),['Linux-product','Linux-native','Linux-san','Linux-netem','macOS-native']);
assert.equal(new Set(e.reports.map(t=>t.report)).size,5);
for(const [i,t] of e.reports.entries()){
  const n=[0,1,1,1,2][i],a=e.archives[n],j=e.checks[n];
  assert.equal(t.run,e.run);assert.equal(t.commit,e.checkout);assert.equal(t.job,String(j.id));
  assert.equal(t.attempt,String(j.attempt));assert.equal(t.artifact,a.id);
  assert.equal(t.digest,'sha256:'+a.sha256);assert.match(t.report,digest);
  assert.deepEqual(t.protocols.map(p=>p.protocol),['h2','h3']);
  const budget=i===3?10000:750;
  if(i===3)assert(Number.isSafeInteger(t.drops)&&t.drops>0);
  else assert.equal(t.drops,undefined);
  for(const p of t.protocols){
    assert(Number.isSafeInteger(p.recoveryNs)&&p.recoveryNs>0&&p.recoveryNs<=budget*1e6);
    assert(Number.isSafeInteger(p.stalledNs)&&p.stalledNs>=(budget-1)*1e6&&p.stalledNs<(budget+Math.floor(budget/4))*1e6);
  }
}
console.log('Consistent unsigned review packet',e.run,e.checkout,source);
console.log('Check original job provenance independently. Production remains blocked.');
