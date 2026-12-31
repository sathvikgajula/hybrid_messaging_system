// Check the redacted record and the local test inventory. This does not
// authenticate GitHub, verify signatures, or substitute for CI.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read = name => readFileSync(new URL(name, import.meta.url), 'utf8').trimEnd();
const lines = name => read(name).split('\n');
const csv = name => lines(name).slice(1).map(line => line.split(','));
const hex = /^[0-9a-f]{64}$/;
const commits = lines('commits.txt').map(line => line.split(' '));
assert.equal(commits.length, 26);
assert.equal(commits[21][0], 'd46fb0fdfdf38622a7ba33a91b0b56211c8d7001');
assert.equal(commits[21][1], '7be10abfa78efefdbce36011a2e8344e426b4b6a');
assert.equal(commits.at(-1)[0], '4f6240337a1f33e4d1e1332f64a2adb036bb61df');

const jobs = csv('runner.csv');
assert.equal(jobs.length, 10);
assert.equal(new Set(jobs.map(j => j[1])).size, 10);
jobs.forEach(([attempt,id,start,end,seconds,runner,steps,error,warning], i) => {
  assert.equal(+attempt, i+1);
  assert.match(id, /^\d+$/);
  assert.equal(Date.parse(end) - Date.parse(start), +seconds * 1000);
  assert([900, 901].includes(+seconds));
  assert.deepEqual([runner,steps,error,warning], ['0','0','hosted-runner-not-acquired','macOS-arm64-capacity']);
});

function reports(name, run, commit, main) {
  const rows = JSON.parse(read(name));
  const expected = ['Linux-product','Linux-native','Linux-san','Linux-netem'];
  if (main) expected.push('macOS-native');
  assert.deepEqual(rows.map(r => r.os+'-'+r.profile), expected);
  for (const row of rows) {
    assert.equal(row.run, run);
    assert.equal(row.commit, commit);
    assert.equal(row.attempt, '1');
    assert.match(row.digest, /^sha256:[0-9a-f]{64}$/);
    assert.match(row.report, hex);
    assert.deepEqual(row.protocols.map(p => p.protocol), ['h2','h3']);
    const loss = row.profile === 'netem';
    assert.equal(row.drops, loss ? (main ? 70 : 94) : undefined);
    const ms = loss ? 10000 : 750;
    for (const p of row.protocols) {
      assert(Number.isSafeInteger(p.stalledNs) && p.stalledNs >= (ms-1)*1e6);
      assert(p.stalledNs < (ms+Math.floor(ms/4))*1e6);
      assert(Number.isSafeInteger(p.recoveryNs) && p.recoveryNs > 0 && p.recoveryNs <= ms*1e6);
    }
  }
}
reports('main190-reports.json','52481163591','608e6c60a49221e8ecba9e50f4aecdf1bfb34c12',true);
reports('pr191-reports.json','52490548306','7090b3c40d9f5696df7af1f3719a3c8bc6d4c774',false);
const cases = csv('ctest.csv');
assert.equal(cases.length, 181);
for (const [profile,count] of Object.entries({release:89,san:87,mls:4,mlssan:1})) {
  const group = cases.filter(c => c[0] === profile);
  assert.equal(group.length,count);
  assert.equal(new Set(group.map(c=>c[1])).size,count);
  for (const [,name,status,time] of group) {
    assert.equal(status,name === 'media-codec-only' ? 'notrun' : 'passed');
    assert(Number.isFinite(+time) && +time >= 0);
  }
  if (profile === 'release' || profile === 'san') {
    for (const name of ['shared-client-core','vault-restarts','direct-session-e2e','media-codec-only']) {
      assert(group.some(c=>c[1]===name));
    }
  }
}
const samples = csv('interop.csv');
assert.equal(samples.length,20);
const ms = samples.map(([n,t,k],i) => {
  assert.equal(+n,i+1);
  assert.equal(k,'4');
  assert(Number.isFinite(+t) && +t>0);
  return +t;
}).sort((a,b)=>a-b);
console.log('Local inventory verified. MLS 80 lifecycles, process median_ms=' +
  (ms[9]+ms[10])/2 + ' p95_ms=' + ms[18] + '. PR #191 incomplete, macOS absent.');
