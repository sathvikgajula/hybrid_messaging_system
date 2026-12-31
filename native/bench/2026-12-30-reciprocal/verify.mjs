import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const rows=p=>readFileSync(new URL(p,import.meta.url),'utf8').trim().split('\n');
const csv=p=>rows(p).slice(1).map(line=>line.split(','));
const cases=csv('ctest.csv');
assert.equal(cases.length,190);
for(const [type,count] of Object.entries({release:89,san:87,mls:7,mlssan:7})){
  const list=cases.filter(c=>c[0]===type);
  assert.equal(list.length,count);
  const names=new Set(list.map(c=>c[1]));
  assert.equal(names.size,count);
  for(const [,name,status,seconds] of list){
    assert.equal(status,name==='media-codec-only'?'skipped':'passed');
    assert(Number.isFinite(+seconds) && +seconds>=0);
  }
  if(type.startsWith('mls')) {
    for(const n of ['exact-suite','fork','independent-interop','isolated-interop',
      'durable-adapter','cross-engine-restarts','reciprocal-recovery'])assert(names.has('research-mls-'+n));
  } else {
    assert(!list.some(c=>c[1].startsWith('research-mls-')));
    for(const n of ['direct-session-e2e','vault-restarts','shared-client-core','media-codec-only'])assert(names.has(n));
  }
}
const samples=csv('timing.csv');
assert.equal(samples.length,20);
const t=samples.map(([num,ms],i)=>{
  assert.equal(num,String(i+1));
  assert.match(ms,/^\d+\.\d{3}$/);
  assert(+ms>0);
  return +ms;
}).sort((a,b)=>a-b);
assert.deepEqual([t[0],(t[9]+t[10])/2,t[18],t[19]],[1134.421,1158.9665,1228.558,1258.416]);
const controls=rows('controls.txt');
assert.equal(controls.filter(l=>l.startsWith('✔ ')).length,30);
assert.equal(controls.filter(l=>l==='ℹ fail 0').length,2);
assert.equal(controls.filter(l=>l.startsWith('test isolated::')&&l.endsWith(' ... ok')).length,2);
const history=rows('projection.txt');
assert.equal(history.length,33);
for (const [i,row] of history.entries()) {
  const [k,s,t]=row.split(' ');
  assert.equal(+k,i+1);
  for(const sha of [s,t])assert.match(sha,/^[0-9a-f]{40}$/);
}
assert.equal(history[20],'21 d46fb0fdfdf38622a7ba33a91b0b56211c8d7001 8f97698fe77447cbb421d7d0d2f2b852bfe251a3');
assert.equal(history[32],'33 4670473fbb72ca57b502050043db7bc074f0652e bfcb6d1520016127672bc4953113ce41fe6e5016');
const kill=csv('termination.csv');
const mls=cases.filter(row=>row[0].startsWith('mls'));
assert.equal(kill.length,14);
assert.deepEqual(kill.map(r=>r.slice(0,3)),mls.map(r=>r.slice(0,3)));
for(const row of kill)assert(Number.isFinite(+row[3]) && +row[3]>0);
const cycles=csv('termination-timing.csv');
assert.equal(cycles.length,20);
const ordered=cycles.map(([num,ms],i)=>{
  assert.equal(num,String(i+1));
  assert.match(ms,/^\d+\.\d{3}$/);
  return +ms;
}).sort((a,b)=>a-b);
assert.deepEqual([ordered[0],(ordered[9]+ordered[10])/2,ordered[18],ordered[19]],
  [1287.034,1339.812,1393.255,1518.647]);
const scheduling=rows('schedule-controls.txt');
assert.equal(scheduling.filter(l=>l.startsWith('✔ ')).length,13);
assert(scheduling.includes('ℹ pass 13') && scheduling.includes('ℹ fail 0'));
const times=csv('schedule.csv');
assert.equal(times.length,7);
const [proof,android,product,ios,...matrix]=times;
assert(Date.parse(ios[3])>=Date.parse(proof[5]));
const barrier=Math.max(...[proof,android,product,ios].map(row=>Date.parse(row[5])));
assert(matrix.every(row=>Date.parse(row[3])>=barrier));
assert.equal(times.filter(row=>row[8]==='success').length,6);
const attempts=csv('acquisition.csv');
assert.equal(attempts.length,2);
assert.deepEqual(attempts[0].slice(2,9),['163774507014','7','235','901','0','0','cancelled']);
assert.deepEqual(attempts[1].slice(2,9),['163782648984','1','1450','867','1000002414','24','success']);
const reports=JSON.parse(rows('pr191-staged.json').join('\n'));
const inventory=JSON.parse(rows('linux-inventory.json').join('\n'));
assert.equal(inventory.rows.length,4);
assert.deepEqual(reports.map(x=>x.os+'-'+x.profile),
  ['Linux-product','Linux-native','Linux-san','Linux-netem','macOS-native']);
for(const [i,r] of reports.entries()) {
  assert.equal(r.run,'52899962549');
  assert.equal(r.commit,'8e4255f29bf414e68b6b1619572d5a1e5e88beee');
  assert.deepEqual(r.protocols.map(p=>p.protocol),['h2','h3']);
  assert.equal(r.attempt,i===4?'2':'1');
  assert.match(r.digest,/^sha256:[0-9a-f]{64}$/);
  assert.match(r.report,/^[0-9a-f]{64}$/);
  if (i===4) assert.equal(r.job,'163782648984');
  else {
    const {run,commit,attempt,os,job,...rest}=r;
    assert.deepEqual({...rest,job:+job},inventory.rows[i]);
  }
}
assert.equal(reports[3].drops,61);
console.log('PASS local evidence consistency only');
