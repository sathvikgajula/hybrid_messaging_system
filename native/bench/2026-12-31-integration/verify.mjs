// Public consistency checks. Full verification still needs the original
// authenticated GitHub inputs and the separate offline verifier.
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
const here=new URL('.',import.meta.url);
const read=name=>readFileSync(new URL(name,here),'utf8').trimEnd();
const projected=read('../2026-12-30-reciprocal/projection.txt').split('\n');
const names=['android-apk-build','formal-verification-proverif','ios-mobile-build',
  'native-profile (macos-15)','native-profile (ubuntu-24.04)','native-profile (windows-2022)',
  'python-free-product-verify'];
const profiles=['Linux-product','Linux-native','Linux-san','Linux-netem','macOS-native'];
const mac=names[3],linux=names[4],product=names[6];
const files=readdirSync(here).filter(f=>/^pr-\d+\.json$/.test(f)).sort();
assert.deepEqual(files,['pr-191.json','pr-192.json','pr-193.json']);
const expected=new Map([
  [191,[0,52899962549,52905041149]],
  [192,[21,52908044576,52910672918]],
  [193,[17,52921045792,52924388036]]
]);
const runs=new Set();
const producers=new Set(), reportHashes=new Set(), archives=new Set();
let copied=0;
let base='608e6c60a49221e8ecba9e50f4aecdf1bfb34c12',total=0;
for(const file of files) {
  const p=JSON.parse(read(file));
  assert.equal(file,'pr-'+p.pull+'.json');
  const [length,prRun,mainRun]=expected.get(p.pull);
  assert.equal(p.replay?.length??0,length);
  assert.deepEqual(p.runs.map(r=>r.run),[prRun,mainRun]);
  for(const key of ['base','head','testMerge','main','tree'])assert.match(p[key],/^[0-9a-f]{40}$/);
  assert.equal(p.base,base);
  assert.deepEqual(p.parents,p.parents.length===1?[base]:[base,p.head]);
  assert.deepEqual(p.runs.map(r=>r.event),['pull_request','push']);
  assert.deepEqual(p.runs.map(r=>r.checkout),[p.testMerge,p.main]);
  for(const r of p.runs) {
    assert(Number.isSafeInteger(r.run)&&r.run>0&&!runs.has(r.run));
    runs.add(r.run);
    assert.deepEqual(r.checks.map(c=>c.name).sort(),names);
    assert(Number.isSafeInteger(r.attempt)&&r.attempt>=1);
    for(const field of ['id','producer'])assert.equal(new Set(r.checks.map(c=>c[field])).size,7);
    const one=name=>r.checks.find(c=>c.name===name);
    for(const c of r.checks) {
      assert(c.steps>0 && c.attempt>=1 && c.attempt<=r.attempt);
      assert.equal(c.attempt===r.attempt,c.producer===c.id);
      for(const n of [c.id,c.producer,c.steps,c.attempt])assert(Number.isSafeInteger(n)&&n>0);
      assert(!producers.has(c.producer));
      producers.add(c.producer);
      if(c.id!==c.producer)copied++;
      assert.equal(c.os,c.name===mac||c.name===names[2]?'macos-15':c.name===names[5]?'windows-2022':'ubuntu-24.04');
      assert(Date.parse(c.requested)<=Date.parse(c.start)&&Date.parse(c.start)<Date.parse(c.end));
    }
    // The separate schedule check verifies the first attempt including
    // cancelled jobs. Here we see only the successful producers.
    const ios=one(names[2]);
    if(ios.attempt===one(names[1]).attempt)
      assert(Date.parse(ios.requested)>=Date.parse(one(names[1]).end));
    for(const n of [mac,linux,names[5]]) {
      for(const prior of [names[0],names[1],names[2],product]) {
        if(one(n).attempt===one(prior).attempt)
          assert(Date.parse(one(n).requested)>=Date.parse(one(prior).end));
      }
    }
    assert.deepEqual(r.reports.map(x=>x.os+'-'+x.profile),profiles);
    const byProducer=new Map();
    for(const x of r.reports) {
      const check=one(x.os==='macOS'?mac:x.profile==='product'?product:linux);
      assert.equal(x.commit,r.checkout);
      assert.equal(x.run,String(r.run));
      assert.equal(x.job,String(check.producer));
      assert.equal(x.attempt,String(check.attempt));
      assert.match(x.report,/^[0-9a-f]{64}$/);
      assert.match(x.digest,/^sha256:[0-9a-f]{64}$/);
      assert(!reportHashes.has(x.report));
      reportHashes.add(x.report);
      assert(Number.isSafeInteger(x.artifact)&&x.artifact>0);
      if(!byProducer.has(x.job)){
        assert(!archives.has(x.artifact));
        archives.add(x.artifact);
        byProducer.set(x.job,[x.artifact,x.digest]);
      }
      assert.deepEqual(byProducer.get(x.job),[x.artifact,x.digest]);
      assert.deepEqual(x.protocols.map(v=>v.protocol),['h2','h3']);
      const loss=x.profile==='netem';
      if(loss)assert(Number.isSafeInteger(x.drops)&&x.drops>0);
      else assert.equal(x.drops,undefined);
      const budget=loss?10000:750;
      for(const v of x.protocols){
        assert(Number.isSafeInteger(v.stalledNs)&&v.stalledNs>=(budget-1)*1e6&&v.stalledNs<(budget+Math.floor(budget/4))*1e6);
        assert(Number.isSafeInteger(v.recoveryNs)&&v.recoveryNs>0&&v.recoveryNs<=budget*1e6);
      }
    }
  }
  if(p.replay){
    const ids=new Set();
    for(const c of p.replay) {
      assert(!ids.has(c.sha));ids.add(c.sha);
      for(const s of [c.sha,c.source,c.tree])assert.match(s,/^[0-9a-f]{40}$/);
      const i=++total;
      assert.equal(c.index,i>33?i+1:i); // staging mirror 34 was already integrated
      if(c.index<=33)assert.equal(projected[i-1],[c.index,c.source,c.tree].join(' '));
    }
    assert.equal(p.replay.at(-1).sha,p.head);
    assert.equal(p.replay.at(-1).tree,p.tree);
  }
  base=p.main;
}
const original=JSON.parse(read('first-run-193.json'));
assert.equal(original.accepted,false);
assert.equal(original.run,52913356001);
const cancelled=original.jobs.filter(j=>j.conclusion==='cancelled');
assert.deepEqual(cancelled.map(j=>[j.id,j.runner_id,j.steps,
  (Date.parse(j.completed_at)-Date.parse(j.created_at))/1000]),
  [[163815958869,0,0,900],[163831921676,0,0,901]]);
const duplicated=original.artifacts.filter(a=>a.name==='sealed-ubuntu-24.04-X64');
assert.deepEqual(duplicated.map(a=>a.id).sort(),[18309649698,18311965834]);
for (const job of original.jobs.filter(j=>j.name===linux)) {
  assert.equal(duplicated.filter(a=>Date.parse(a.created_at)>=Date.parse(job.started_at)
    &&Date.parse(a.created_at)<=Date.parse(job.completed_at)).length,1);
}
assert.equal(base,'9d1764420cad7e8be3162c4cd6eececa4a25ab5e');
assert.equal(total,38);
assert.equal(archives.size,18);
assert.equal(reportHashes.size,30);
console.log('Consistent records:',files.length,'integrations,',runs.size,'runs,',
  reportHashes.size,'reports,',copied,'carried-forward checks,',total,'replayed changes');
