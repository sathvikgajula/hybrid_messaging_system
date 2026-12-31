import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {Quota} from './quota.mjs';
const id=i=>i.toString(16).padStart(64,'0');
const scope=id(1);
function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'sealed-quotas-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const f=join(dir,'issuer.db');
  const db=new Quota(f,true);
  db.enroll(scope,1,10,20,[id(3),id(4),id(5)]);
  db.close();
  return f;
}
test('all or nothing enrollment, bounded grants, revocation and restart',t=>{
  const f=fixture(t);
  const db=new Quota(f);
  assert.throws(()=>db.enroll(id(2),1,10,20,[id(6),id(3)]));
  assert.throws(()=>db.enroll(id(2),1,10,20,Array.from({length:4097},(_,i)=>id(i+100))));
  db.enroll(id(8),1,10,20,Array.from({length:4096},(_,i)=>id(i+100)));
  db.enroll(id(2),1,10,20,[id(6)]);
  assert.equal(db.spend(scope,1,id(6),10),false);
  assert.equal(db.spend(scope,2,id(3),10),false);
  assert.equal(db.spend(scope,1,id(3),10),true);
  db.close();
  const reopen=new Quota(f);
  assert.equal(reopen.spend(scope,1,id(3),10),false);
  assert(reopen.revoke(scope));
  reopen.close();
  const after=new Quota(f);
  assert.equal(after.spend(scope,1,id(4),11),false);
  assert.throws(()=>after.enroll(scope,1,10,21,[id(11)]));
  after.close();
  assert.throws(()=>new Quota(f+'.absent'));
});
test('expiry is exclusive and survives observed clock reversal',t=>{
  const f=fixture(t),q=new Quota(f);
  for (const n of [9, NaN, 10.5, Infinity]) assert.equal(q.spend(scope,1,id(3),n),false);
  assert(q.spend(scope,1,id(3),19));
  assert.equal(q.spend(scope,1,id(4),20),false);
  q.close();
  const fresh=new Quota(f);
  assert.equal(fresh.spend(scope,1,id(4),19),false);
  fresh.close();
});
test('eight processes competing for three authorized spends',async t=>{
  const f=fixture(t);
  const worker=`import {Quota} from '${new URL('./quota.mjs',import.meta.url)}';
   const q=new Quota(process.argv[1]);
   for (const i of [3,4,5]) if(q.spend('${scope}',1,i.toString().padStart(64,'0'),12)) console.log(i);
   q.close();`;
  const competed=await Promise.all(Array.from({length:8},()=>new Promise((ok,fail)=>{
    const p=spawn(process.execPath,['--input-type=module','-e',worker,f],{stdio:['ignore','pipe','inherit']});
    let out='';
    p.stdout.on('data',b=>out+=b);
    p.on('error',fail);
    p.on('close',code=>code===0?ok(out.split(/\s+/).filter(Boolean)):fail(Error('child failed')));
  })));
  assert.deepEqual(competed.flat().sort(),['3','4','5']);
});
