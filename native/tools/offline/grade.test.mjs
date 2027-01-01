import test from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {mkdtempSync, rmSync, writeFileSync, appendFileSync, symlinkSync, unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {seal,grade,required} from './grade.mjs';

const ctx=['1'.repeat(40),'2'.repeat(40),'123','1',...['3','4','5'].map(s=>s.repeat(64))];
const directory=mkdtempSync(join(tmpdir(),'sealed-grade-'));
test.after(()=>rmSync(directory,{recursive:true,force:true}));
function sample(id, change={}) {
  const dir=mkdtempSync(join(directory,id));
  const list=change.list??required;
  writeFileSync(join(dir,'inventory.json'),JSON.stringify({kind:'ctestInfo',version:{major:1},tests:list.map(name=>({name}))}));
  const tests=change.actual??list;
  const xml='<testsuite failures="0" disabled="0" skipped="0" tests="'+tests.length+'">'+tests.map((n,i)=>
    '<testcase name="'+n+'" time="0.1" status="'+(i===0&&change.status||'run')+'"/>').join('')+'</testsuite>';
  writeFileSync(join(dir,'results.xml'),xml);
  writeFileSync(join(dir,'packages.tsv'),'example\t1\n');
  writeFileSync(join(dir,'payload.sha256'),['sealed-cli','sealed-provider-check','sealed-media-quality-test','libsealed-crypto.a']
    .map(name=>'a'.repeat(64)+'  '+name+'\n').join(''));
  return [dir,seal(dir,ctx)];
}
test('full nonempty evaluation',()=>{
  assert.equal(required.length,90);
  const [dir,d]=sample('pass',{list:required.slice().reverse()});
  assert.equal(grade(dir,d,ctx).passed,required.length);
});
test('externally fixed digest and coordinates',()=>{
  const [dir,d]=sample('coordinates');
  assert.throws(()=>grade(dir,'0'.repeat(64),ctx));
  for(let i=0;i<ctx.length;++i) {
    const c=ctx.slice();c[i]='9'.repeat(ctx[i].length);
    assert.throws(()=>grade(dir,d,c));
  }
});
for(const [id,change] of Object.entries({
  missing:{list:required.slice(1)},duplicated:{list:required.concat(required[0])},
  extraCase:{list:required.concat('unexpected')},
  replaced:{list:required.slice(0,-1).concat('substitute')},
  incomplete:{actual:required.slice(1)}, repeated:{actual:required.slice(1).concat(required[1])},
  skip:{status:'notrun'},failed:{status:'fail'}
})) test('refuse re-sealed '+id,()=>{
  const [dir,d]=sample(id,change);
  assert.throws(()=>grade(dir,d,ctx));
});
for(const name of ['results.xml','receipt.json','inventory.json','packages.tsv','payload.sha256','extra'])
  test('refuse changed '+name,()=>{
    const [dir,d]=sample('changed');appendFileSync(join(dir,name),' ');
    assert.throws(()=>grade(dir,d,ctx));
  });
test('refuse nonregular input',()=>{
  const [dir,d]=sample('link');unlinkSync(join(dir,'results.xml'));
  symlinkSync('inventory.json',join(dir,'results.xml'));
  assert.throws(()=>grade(dir,d,ctx));
});
