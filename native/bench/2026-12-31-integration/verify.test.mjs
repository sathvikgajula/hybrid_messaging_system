// Only sanitized receipts are copied. No network or credentials are needed.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {copyFileSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';

function check(change) {
  const root=mkdtempSync(join(tmpdir(),'sealed-receipts-'));
  try {
    const dir=join(root,'records');
    mkdirSync(dir);
    const project='2026-12-30-reciprocal';
    mkdirSync(join(root,project));
    copyFileSync(new URL('../'+project+'/projection.txt',import.meta.url),join(root,project,'projection.txt'));
    for(const file of ['verify.mjs','first-run-193.json','pr-191.json','pr-192.json','pr-193.json'])
      copyFileSync(new URL(file,import.meta.url),join(dir,file));
    const path=join(dir,'pr-193.json');
    const data=JSON.parse(readFileSync(path,'utf8'));
    if(change) {
      change(data,data.runs[1]);
      writeFileSync(path,JSON.stringify(data));
    }
    const r=spawnSync(process.execPath,['verify.mjs'],{cwd:dir,timeout:10000,encoding:'utf8'});
    if(r.error)throw r.error;
    if(change){
      assert.equal(r.status,1);
      assert.match(r.stderr,/AssertionError/);
      assert.equal(r.stdout,'');
    }else{
      assert.equal(r.status,0,r.stderr);
      assert.match(r.stdout,/30 reports, 12 carried-forward checks, 38 replayed changes/);
    }
  } finally {
    rmSync(root,{recursive:true,force:true});
  }
}
test('accept the complete published receipts',()=>check());
for(const [label,change] of Object.entries({
  'short replay':p=>p.replay.splice(4,1),
  'wrong main':p=>p.main='0'.repeat(40),
  'wrong run':(_,r)=>r.run++,
  'duplicate check':(_,r)=>r.checks[1]=r.checks[0],
  'copied job attributed to retry':(_,r)=>r.reports[0].attempt=String(r.attempt),
  'duplicate transport profile':(_,r)=>r.reports[1]=r.reports[0],
  'missing transport report':(_,r)=>r.reports.pop(),
  'same report under multiple names':(_,r)=>r.reports[1].report=r.reports[0].report,
  'split Linux artifact':(_,r)=>r.reports[2].artifact++,
  'missing packet loss':(_,r)=>r.reports[3].drops=0,
  'recovery beyond limit':(_,r)=>r.reports[3].protocols[1].recoveryNs=10000000001
})) test('reject '+label,()=>check(change));
