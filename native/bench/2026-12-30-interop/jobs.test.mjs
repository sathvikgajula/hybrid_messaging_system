// Offline controls, using the preserved main push as input. Mutations only
// affect in-memory copies. Nothing below produces GitHub or merge evidence.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {test} from 'node:test';
import {checkArtifact,coordinates,producers} from './jobs.mjs';

const id=52481163591;
const head='608e6c60a49221e8ecba9e50f4aecdf1bfb34c12';
const read=name=>JSON.parse(readFileSync(resolve(process.argv[2],String(id),name+'.json'),'utf8'));
const run=read('run');
const inputs=read('jobs');
const product=read('artifacts').artifacts.find(a=>a.name==='sealed-product-transport');
const pin={id,attempt:1,head,branch:'main',base:'-',commit:head};
test('main coordinates and original producers',()=>{
  coordinates(run,pin);
  assert.deepEqual(producers(run,inputs).map(j=>j.id),[
    162355790844,162355790840,162355790977,162355790722,162355790972,162355790467,162355790811
  ]);
  checkArtifact(product,producers(run,inputs)[0]);
});
for(const [field,value] of Object.entries({
  run_attempt:2, head_sha:'a'.repeat(40), head_branch:'test', event:'pull_request',
  workflow_id:0, head_repository:{id:1,full_name:run.head_repository.full_name}
})) test('reject changed '+field,()=>assert.throws(()=>coordinates({...run,[field]:value},pin)));
function copied() {
  const original=structuredClone(inputs.jobs);
  const copies=structuredClone(original);
  for(const job of copies) {
    job.id+=1000000;
    job.run_attempt=2;
    job.created_at='2026-12-30T00:01:02Z';
  }
  return {original,copies,verify:()=>producers({...run,run_attempt:2},
    {jobs:[...original,...copies],total_count:14})};
}
test('resolve copied checks to the actual earlier attempts',()=>{
  const sample=copied();
  assert.deepEqual(sample.verify(),producers(run,inputs));
});
for(const [label,change] of Object.entries({
  'missing attempt':s=>s.original.pop(),
  'duplicated job':s=>s.copies[1].id=s.copies[0].id,
  'duplicated context':s=>s.copies[1]={...s.copies[0],id:s.copies[1].id},
  'other run':s=>s.original[2].run_id++,
  'foreign branch':s=>s.original[3].head_branch='other',
  'other runner':s=>s.copies[0].runner_id++,
  'changed step':s=>s.copies[2].steps[0].name='changed',
  'ambiguous origin':s=>s.copies[1].created_at=s.original[1].created_at,
  'skipped required step':s=>{
    for(const job of [...s.original,...s.copies])
      for(const step of job.steps) if(step.name.startsWith('Upload product')) step.conclusion='skipped';
  },
  'cancelled macOS':s=>s.copies.find(j=>j.name==='native-profile (macos-15)').conclusion='cancelled',
  'missing runner':s=>s.copies[6].runner_id=0
})) test('reject '+label,()=>{
  const sample=copied();
  change(sample);
  assert.throws(sample.verify);
});
for(const [label,change] of Object.entries({
  'artifact predates job':a=>a.created_at='2020-01-01T00:00:00Z',
  'expired archive':a=>a.expired=true,
  'wrong artifact run':a=>a.workflow_run.id++,
  'wrong artifact repository':a=>a.workflow_run.repository_id++,
  'wrong artifact revision':a=>a.workflow_run.head_sha='b'.repeat(40),
})) test('reject '+label,()=>{
  const a=structuredClone(product);
  change(a);
  assert.throws(()=>checkArtifact(a,producers(run,inputs)[0]));
});
