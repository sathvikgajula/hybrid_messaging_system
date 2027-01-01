// Isolated review of an abstract accounting machine and synthetic SQL traces.
// No credential issuance, network or product code path.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const read = path => readFileSync(new URL(path,import.meta.url));
const input = read('./accounting.smt2');
assert.equal(sha(input),'87dcb38e2ad9ec250918b78c7c4630036f0ed9e8211b6c7f1ef001f78cdfdc97');
assert.equal(sha(read('../quota.mjs')),'96cd077647fc5441e6433a4d4ace7ff9eae3217d91af11c12dc5dd11fb584822');
const expected = [...input.toString().matchAll(/^; expect (sat|unsat) \| (.+)$/gm)];
assert.equal(expected.length,22);
assert.equal(expected.length,input.toString().match(/^\(check-sat\)$/gm).length);
assert.equal(new Set(expected.map(x=>x[2])).size,expected.length);
const dir = mkdtempSync(join(tmpdir(),'sealed-accounting-'));

function solve() {
  const options={input,encoding:'utf8',timeout:60000,maxBuffer:1024*1024};
  let run=spawnSync('z3',['-in','-smt2'],options);
  if(run.error?.code==='ENOENT' && process.platform==='linux'){
    const bin=join(dir,'driver');
    const file=fileURLToPath(new URL('../../formal/composition/z3-driver.c',import.meta.url));
    const cc=spawnSync('cc',['-std=c11','-pedantic','-Wall','-Wextra','-Werror',file,
      '-l:libz3.so.4','-o',bin],{encoding:'utf8',timeout:30000});
    assert.equal(cc.status,0,cc.stderr||String(cc.error));
    run=spawnSync(bin,[],options);
  }
  if(run.error)throw run.error;
  assert.equal(run.status,0,[run.stderr,run.stdout].join('\n'));
  if(run.stderr)process.stderr.write(run.stderr);
  const results=run.stdout.trim().split(/\s+/);
  assert.equal(results.length,expected.length);
  for(const [i,[,verdict,label]] of expected.entries()){
    assert.equal(results[i],verdict,label);
    console.log(verdict,label);
  }
  console.log('SMT-LIB SHA-256',sha(input));
}

const id = i => i.toString(16).padStart(64,'0');
const scope=id(90);
function exerciseDebit(Quota) {
  const path=join(dir,'grant');
  let q=new Quota(path,true);
  try {
    const serials=Array.from({length:4},(_,i)=>id(i));
    q.enroll(scope,2,10,100,serials);
    assert.equal(q.spend(scope,3,id(1),99),false); // epoch mismatch cannot move clock
    assert.equal(q.spend(scope,2,id(7),20),false); // unknown serial moves clock
    q.close();
    q=new Quota(path);
    assert.equal(q.spend(scope,2,id(1),19),false);
    assert.equal(q.spend(scope,2,id(1),20),true); // discard result after commit
    q.close();
    q=new Quota(path);
    assert.equal(q.spend(scope,2,id(1),20),false);
    assert.equal(q.spend(scope,2,id(2),20),true);
    assert.equal(q.spend(scope,2,id(1),80),false); // duplicate also moves clock
    assert.equal(q.spend(scope,2,id(3),79),false);
    assert.equal(q.spend(scope,2,id(3),80),true);
    assert(q.revoke(scope));
    q.close();
    q=new Quota(path);
    assert.equal(q.spend(scope,2,id(0),81),false);
  } finally {q.close();}
  console.log('SQLite clock, restart, lost response, repeated serial and revocation passed');
}

function* orders(xs){
  if(!xs.length){yield [];return;}
  for(const x of xs)for(const tail of orders(xs.filter(y=>y!==x)))yield [x,...tail];
}

// Labels index four public ideal credentials. The private permutation maps
// each to an owner. Quota only handles the debit part of this trace.
function sameView(Quota){
  const requests=[2,1,2,0,3,3,1,0];
  const expected=[true,true,false,true,true,false,false,false];
  const members=[0,1,2,3];
  let count=0;
  for(const owner of orders(members)){
    const q=new Quota(join(dir,'batch-'+count),true);
    try{
      q.enroll(scope,2,10,100,members.map(id));
      for(const member of members)assert(q.spend(scope,2,id(member),12));
    }finally{q.close();}
    const spent=new Set();
    const decisions=requests.map(label=>{
      const member=owner[label];
      if(spent.has(member))return false;
      spent.add(member);
      return true;
    });
    assert.deepEqual(decisions,expected);
    assert.equal(spent.size,4);
    count++;
  }
  assert.equal(count,24);
  console.log('24 owner assignments, 192 ideal redemption decisions, same fixed public trace');
}
try {
  solve();
  const {Quota}=await import('../quota.mjs');
  exerciseDebit(Quota);
  sameView(Quota);
  console.log('13 obligations proved, 9 satisfiable checks. Ideal interface only.');
}finally{rmSync(dir,{recursive:true,force:true});}
