// Synthetic timestamp controls. No Actions job or success is produced here.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {slug} from '../2026-12-30-interop/jobs.mjs';

const script=fileURLToPath(new URL('schedule.mjs',import.meta.url));
const repository={id:1020608901,full_name:slug};
const run={id:1,name:'Hybrid Messaging CI',repository,head_repository:repository,
  head_branch:'fixture',head_sha:'a'.repeat(40),run_attempt:1,
  event:'pull_request',workflow_id:212129842,path:'.github/workflows/test.yml'};
const at=n=>'2026-01-01T00:00:'+String(n).padStart(2,'0')+'Z';
function check(change=()=>{}) {
  const dir=mkdtempSync(join(tmpdir(),'sealed-schedule-'));
  try {
    const jobs=['formal-verification-proverif','android-apk-build','python-free-product-verify',
      'ios-mobile-build','native-profile (ubuntu-24.04)','native-profile (macos-15)',
      'native-profile (windows-2022)'].map((name,i)=>({
        name,id:11+i,run_id:run.id,run_attempt:1,head_sha:run.head_sha,head_branch:run.head_branch,
        workflow_name:run.name,labels:[i===3||i===5?'macos-15':i===6?'windows-2022':'ubuntu-24.04'],
        created_at:at(i<3?0:i===3?2:10),started_at:at(i<3?1:i===3?3:12),
        completed_at:at([2,4,10,8,19,18,17][i]),runner_id:21+i,steps:[{}],
        status:'completed',conclusion:'success'
      }));
    change(jobs);
    mkdirSync(join(dir,'1'));
    writeFileSync(join(dir,'1/run.json'),JSON.stringify(run));
    writeFileSync(join(dir,'1/jobs.json'),JSON.stringify({jobs,total_count:jobs.length}));
    const r=spawnSync(process.execPath,[script,dir,'1','1',run.head_sha,run.head_branch,
      'b'.repeat(40),'c'.repeat(40)],{encoding:'utf8',timeout:10000});
    if(r.error)throw r.error;
    return r;
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
}

test('allow exact barriers and delayed allocation',()=>{
  const r=check();
  assert.equal(r.status,0,r.stderr);
  assert.equal(r.stdout.trim().split('\n').length,8);
});
test('zero-step cancellation remains explicitly cancelled',()=>{
  const r=check(j=>Object.assign(j[5],{conclusion:'cancelled',runner_id:null,steps:[]}));
  assert.equal(r.status,0,r.stderr);
  assert.match(r.stdout,/,0,cancelled$/m);
});
for(const [label,change] of Object.entries({
  'iOS before proof':j=>j[3].created_at=at(1),
  'matrix before product':j=>j[4].created_at=at(9),
  'queued macOS during iOS':j=>j[5].created_at=at(7),
  'slow iOS after creation':j=>j[3].completed_at=at(11),
  'no runner for success':j=>j[5].runner_id=null,
  'wrong Mac image':j=>j[5].labels=['macos-latest'],
  'missing job':j=>j.pop(),
  'duplicated job':j=>j[5].id=j[3].id,
  'unrelated head':j=>j[0].head_sha='d'.repeat(40),
  'invalid timestamp':j=>j[3].completed_at='',
  'unfinished matrix':j=>j[6].status='in_progress'
}))test('reject '+label,()=>{
  const r=check(change);
  assert.equal(r.status,1);
  assert.match(r.stderr,/AssertionError/);
  assert.equal(r.stdout,'');
});
