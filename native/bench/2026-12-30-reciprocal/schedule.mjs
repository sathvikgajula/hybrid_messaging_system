// Check the initial scheduling DAG from GitHub's stored job timestamps.
// This diagnostic cannot approve a merge. The separate verify-run.mjs
// checks all seven conclusions, report producers and archive contents.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {coordinates} from '../2026-12-30-interop/jobs.mjs';

const [dir,id,attempt,head,branch,commit,base]=process.argv.slice(2);
for(const n of [id,attempt])assert.match(n,/^[1-9]\d*$/);
const read=s=>JSON.parse(readFileSync(resolve(dir,id,s+'.json'),'utf8'));
const run=read('run');
coordinates(run,{id:Number(id),attempt:Number(attempt),head,branch,commit,base});
const {jobs,total_count}=read('jobs');
assert.equal(jobs.length,total_count);
assert.equal(new Set(jobs.map(j=>j.id)).size,jobs.length);
const first=jobs.filter(j=>j.run_attempt===1);
assert.equal(first.length,7);
const one=name=>{
  const hits=first.filter(j=>j.name===name);
  assert.equal(hits.length,1);
  return hits[0];
};
const proof=one('formal-verification-proverif');
const ios=one('ios-mobile-build');
const linux=[proof,one('android-apk-build'),one('python-free-product-verify')];
const matrix=['ubuntu-24.04','macos-15','windows-2022'].map(os=>one('native-profile ('+os+')'));
const results=[...linux,ios,...matrix];
for(const [index,j] of results.entries()){
  assert.equal(j.head_sha,head);
  assert.equal(j.head_branch,branch);
  assert.equal(j.run_id,run.id);
  assert.equal(j.workflow_name,run.name);
  assert.deepEqual(j.labels,[['ubuntu-24.04','ubuntu-24.04','ubuntu-24.04',
    'macos-15','ubuntu-24.04','macos-15','windows-2022'][index]]);
  assert(Number.isSafeInteger(j.id) && j.id>0);
  assert(Array.isArray(j.steps));
  assert(j.runner_id===null || (Number.isSafeInteger(j.runner_id) && j.runner_id>=0));
  for(const t of [j.created_at,j.started_at,j.completed_at]) {
    assert.match(t,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
    assert.equal(new Date(t).toISOString(),t.replace('Z','.000Z'));
  }
  assert(Date.parse(j.created_at)<=Date.parse(j.started_at));
  assert.equal(j.status,'completed');
  assert(Date.parse(j.started_at)<=Date.parse(j.completed_at));
  assert(['success','cancelled','failure'].includes(j.conclusion));
  if(j.conclusion==='success')assert(j.runner_id>0 && j.steps.length>0);
}
assert(Date.parse(ios.created_at)>=Date.parse(proof.completed_at),'iOS started too early');
const barrier=Math.max(...linux.concat(ios).map(j=>Date.parse(j.completed_at)));
for(const job of matrix)assert(Date.parse(job.created_at)>=barrier,'native burst overlapped a prerequisite');
const row=j=>[j.run_id,j.id,j.name,j.created_at,j.started_at,j.completed_at,j.runner_id,j.steps.length,j.conclusion].join(',');
console.log('run,job,context,created_utc,started_utc,completed_utc,runner,steps,conclusion');
console.log(results.map(row).join('\n'));
