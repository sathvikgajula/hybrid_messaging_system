import {spawnSync} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';

const mode=process.argv[2];
assert(['public-model','keychain'].includes(mode));
const unlock=randomBytes(32);
function run(operation,expected=0){
  const r=spawnSync('./worker',[operation],{input:unlock,timeout:30000,encoding:'utf8'});
  if(r.error)throw r.error;
  if(r.stderr)process.stderr.write(r.stderr);
  assert.equal(r.signal,expected==='killed'?'SIGKILL':null,operation);
  assert.equal(r.status,expected==='killed'?null:expected,operation);
  assert.equal(r.stdout,expected==='killed'?'checkpoint '+operation+'\n':'',operation);
}
try{
  run('create','killed');
  run('first');
  run('stage','killed');
  run('pending',41);
  run('first');
  run('rotate','killed');
  run('second');
  run('first',41);
  run('second');
  run('cleanup');
  console.log('PASS',mode,'3 killed writers, future and old rows refused, current rows reopened');
}finally{unlock.fill(0);}
