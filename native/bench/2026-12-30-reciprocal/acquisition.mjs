// For a completed hosted run. Summarize only the native Mac attempts.
// This deliberately does not emit an acceptance decision or verify reports.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {coordinates} from '../2026-12-30-interop/jobs.mjs';

const [dir,id,attempt,head,branch,commit,base]=process.argv.slice(2);
for(const n of [id,attempt]) assert.match(n,/^[1-9]\d*$/);
const read=file=>JSON.parse(readFileSync(resolve(dir,id,file+'.json'),'utf8'));
const run=read('run');
coordinates(run,{id:Number(id),attempt:Number(attempt),head,branch,commit,base});
assert.equal(run.status,'completed');
const {jobs,total_count}=read('jobs');
assert.equal(jobs.length,total_count);
assert.equal(new Set(jobs.map(j=>j.id)).size,jobs.length);
assert.equal(jobs.length,7*run.run_attempt);
const rows=[];
for(let n=1;n<=run.run_attempt;n++) {
  const list=jobs.filter(j=>j.run_attempt===n);
  assert.equal(list.length,7);
  assert.equal(new Set(list.map(j=>j.name)).size,7);
  for(const job of list) {
    assert.equal(job.run_id,run.id);
    assert.equal(job.head_sha,run.head_sha);
    assert.equal(job.head_branch,run.head_branch);
    assert.equal(job.workflow_name,run.name);
    assert.equal(job.status,'completed');
    assert(Number.isSafeInteger(job.id) && job.id>0);
  }
  const native=list.find(j=>j.name==='native-profile (macos-15)');
  const ios=list.find(j=>j.name==='ios-mobile-build');
  for(const j of [native,ios]) assert.deepEqual(j.labels,['macos-15']);
  const {created_at,completed_at,started_at,conclusion,runner_id,steps}=native;
  const created=Date.parse(created_at),finished=Date.parse(completed_at);
  assert(created<=Date.parse(started_at) && Date.parse(started_at)<=finished);
  const separation=created-Date.parse(ios.completed_at);
  assert(separation>=0,'native requested before iOS completed');
  const fresh=list.filter(j=>Date.parse(j.created_at)<=Date.parse(j.started_at));
  assert(fresh.includes(native),'native job carried over');
  let outcome='assigned';
  if(!runner_id) {
    assert(runner_id===null || runner_id===0);
    assert.equal(conclusion,'cancelled');
    assert.equal(steps.length,0);
    const annotations=read(native.id+'.annotations');
    assert(annotations.some(x=>x.annotation_level==='failure' &&
      x.message==='The job was not acquired by Runner of type hosted even after multiple attempts'));
    assert(annotations.some(x=>x.annotation_level==='notice' &&
      x.message.includes('capacity constraints, jobs targeting macOS arm64 runners')));
    outcome='hosted-acquisition-failed-with-arm64-notice';
  } else {
    assert(Number.isSafeInteger(runner_id) && runner_id>0 && steps.length>0);
    assert(['success','failure','cancelled'].includes(conclusion));
  }
  rows.push([run.id,n,native.id,fresh.length,separation/1000,(finished-created)/1000,
    runner_id??0,steps.length,conclusion,outcome].join(','));
}
console.log('run,attempt,native_job,new_jobs,gap_after_ios_s,elapsed_s,runner,steps,conclusion,observation');
console.log(rows.join('\n'));
