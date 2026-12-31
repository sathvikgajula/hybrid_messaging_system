// One warmup per path then twenty pairs in alternating order. Each observation
// covers the entire reciprocal scenario. Slot provisioning, compilation and
// final external empty-slot checks are outside the measured interval.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const [exe,adapter]=process.argv.slice(2);
const broker=process.env.SEALED_TRIAL_PROVIDER;
const digest=f=>createHash('sha256').update(readFileSync(f)).digest('hex');
console.error(JSON.stringify([exe,adapter,broker,process.env.SOFTHSM_MODULE].map(digest)));
function checkEmpty(){
 const r=spawnSync(broker,['empty'],{stdio:['ignore','pipe','pipe'],timeout:5000});
 assert.equal(r.status,0,'secret objects remain or broker unavailable');
}
function timed(use){
 checkEmpty();
 let option=use?'--token-reciprocal':'--reciprocal';
 const env={...process.env};
 if(!use)for(const k of ['SEALED_TRIAL_PROVIDER','SOFTHSM2_CONF','FIXTURE_PIN','SEALED_TEST_TOKEN'])delete env[k];
 const start=process.hrtime.bigint();
 const r=spawnSync(exe,[option,adapter],{encoding:'utf8',timeout:90000,env});
 const ns=process.hrtime.bigint()-start;
 assert.equal(r.status,0,option);
 assert(r.stdout.includes('PASS reciprocal suite=0x0021 both_stores=true pending_restored=true retired_epoch=5'));
 assert.equal(r.stdout.includes('PASS reciprocal workers with token-held wrapping keys'),use);
 checkEmpty();
 return ns;
}
console.log('pair,position,mode,wall_ns');
for(let i=0;i<=20;i++) {
 const modes=(i%2===0)?[true,false]:[false,true];
 for(const [j,m] of modes.entries()){
   const ns=timed(m);
   if(i>0)console.log([i,j+1,m?'token':'fixture',ns].join(','));
 }
}
