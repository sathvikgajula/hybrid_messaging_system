import {pathToFileURL} from 'node:url';
// Redacted qualification records. Compare to the authenticated source jobs
// and ZIP digests separately before relying on results for a release decision.
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const read=f=>JSON.parse(readFileSync(new URL(f,import.meta.url)));
export function verify(readRecord=read) {
  const prior=readRecord('../2026-12-31-integration/pr-193.json');
  const revision=readRecord('pr-195.json');
  const metrics=readRecord('measurements.json');
  const sequence=readRecord('replay.json');
  assert.deepEqual([revision.base,revision.head,revision.testMerge,revision.main,revision.tree],[
    'beb80715aaf8b2d036f1ccedb5161075ed5de010','fb7c9928425022c2d7e24393259520a37f1a5bc5',
    'b6765808d2273c134173be199a492f87ac98292a','cac41d39ef018aaef2e89871d90463df2f66b2e7',
    'a2a17edae99681d19c0cc5f11be915d37f34c99a']);
  assert.equal(sequence.length,8);
  let parent=revision.base;
  for(const [i,row] of sequence.entries()){
    assert.equal(row.index,41+i);
    assert.equal(row.parent,parent);
    for(const field of ['tree','source','sha'])assert.match(row[field],/^[a-f0-9]{40}$/);
    parent=row.sha;
  }
  assert.equal(parent,revision.head);
  assert.equal(sequence.at(-1).tree,revision.tree);
  const previous=readRecord('pr-194.json');
  assert.equal(previous.base,prior.main);
  assert.deepEqual([previous.head,previous.testMerge,previous.tree],
    ['f65f82f9357788cfa9b4a530680761f205a2956f','4b9d662abe37dfcf92cbc1940bee1763de6a283d',
      '74dbcb59c9105d2028575ced3792a927fa2c5ced']);
  assert.equal(previous.main,revision.base);
  const [android,formal,ios,mac,linux,windows,product]=[
    'android-apk-build','formal-verification-proverif','ios-mobile-build',
    'native-profile (macos-15)','native-profile (ubuntu-24.04)','native-profile (windows-2022)',
    'python-free-product-verify'];
  const runs=new Map([[194,[52935324477,52939137858]],[195,[53043436170,53047223145]]]);
  const jobs=new Set(), reports=new Set(), archives=new Set();
  for(const [n,p] of [[194,previous],[195,revision]]){
    assert.equal(p.pull,n);
    assert.deepEqual(p.parents,n===194?[p.base]:[p.base,p.head]);
    assert.deepEqual(p.runs.map(x=>x.run),runs.get(n));
    assert.deepEqual(p.runs.map(x=>x.event),['pull_request','push']);
    assert.deepEqual(p.runs.map(x=>x.checkout),[p.testMerge,p.main]);
    for(const r of p.runs){
      assert.equal(r.attempt,1);
      const byName=new Map(r.checks.map(c=>[c.name,c]));
      assert.equal(byName.size,7);
      assert.equal(r.checks.length,7);
      for(const name of [android,formal,ios,mac,linux,windows,product]){
        const c=byName.get(name);
        assert.equal(c.name,name);
        assert.equal(c.os,[ios,mac].includes(name)?'macos-15':name===windows?'windows-2022':'ubuntu-24.04');
        assert(c.attempt===1 && c.steps>0 && c.id===c.producer && !jobs.has(c.id));
        jobs.add(c.id);
        assert(Date.parse(c.requested)<=Date.parse(c.start) && Date.parse(c.start)<Date.parse(c.end));
      }
      assert(Date.parse(byName.get(ios).requested)>=Date.parse(byName.get(formal).end));
      for(const name of [linux,mac,windows])for(const dep of [android,formal,ios,product])
        assert(Date.parse(byName.get(name).requested)>=Date.parse(byName.get(dep).end));
      assert.deepEqual(r.reports.map(t=>t.os+'-'+t.profile),
        ['Linux-product','Linux-native','Linux-san','Linux-netem','macOS-native']);
      const recorded=new Map();
      for(const t of r.reports){
        const c=byName.get(t.os==='macOS'?mac:t.profile==='product'?product:linux);
        assert.deepEqual([t.commit,t.run,t.attempt,t.job],[r.checkout,String(r.run),'1',String(c.producer)]);
        assert.match(t.report,/^[0-9a-f]{64}$/);
        assert.match(t.digest,/^sha256:[0-9a-f]{64}$/);
        assert(!reports.has(t.report));
        reports.add(t.report);
        if(!recorded.has(t.job)){
          assert(!archives.has(t.artifact));archives.add(t.artifact);
          recorded.set(t.job,[t.artifact,t.digest]);
        }
        assert.deepEqual(recorded.get(t.job),[t.artifact,t.digest]);
        const impaired=t.profile==='netem',budget=impaired?10000:750;
        assert(impaired?Number.isSafeInteger(t.drops)&&t.drops>0:t.drops===undefined);
        assert.deepEqual(t.protocols.map(x=>x.protocol),['h2','h3']);
        for(const result of t.protocols){
          assert(Number.isSafeInteger(result.stalledNs)&&result.stalledNs>=(budget-1)*1e6&&
            result.stalledNs<(budget+Math.floor(budget/4))*1e6);
          assert(Number.isSafeInteger(result.recoveryNs)&&result.recoveryNs>0&&result.recoveryNs<=budget*1e6);
        }
      }
    }
  }
  assert.equal(jobs.size,28);assert.equal(reports.size,20);assert.equal(archives.size,12);
  assert.equal(metrics.length,2);
  for(const [i,r] of revision.runs.entries()){
    const m=metrics[i];
    assert.equal(m.checkout,r.checkout);
    assert.equal(m.run,r.run);
    assert(m.Linux.rpcDrops>0);
    for(const system of [m.Linux,m.macOS])for(const count of [2,6,25,50]){
      const row=system.relay[count];
      assert.equal(row.verified,(count-1)*250);
      assert(Number.isFinite(row.worstP95ms)&&row.worstP95ms>0);
    }
  }
  const poll=metrics[0].macOS.nativePoll;
  assert(poll.durationMs>=600000&&poll.updates>=4000&&poll.updates<=18000);
  assert.equal(poll.fps,poll.updates/(poll.durationMs/1000));
  assert(poll.fps>=24&&poll.p50ms<=150&&poll.p95ms<=250&&poll.worstGapMs<1000);
  assert(poll.audioRx>=27000&&poll.reverseAudioRx>=27000);
  for(const key of ['generate','seal_and_shard','network_upload_5nodes_sigkill_resume',
    'network_download_3of5_sigkill_resume','reconstruct_and_decrypt'])
    assert(metrics[0].Linux.seconds[key]>0);
  assert(!metrics[1].Linux.seconds && !metrics[1].macOS.nativePoll);
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  verify();
  console.log('Checked #194 and #195, four protected runs, 28 jobs, 20 transport reports and #195 measurement summaries.');
}
