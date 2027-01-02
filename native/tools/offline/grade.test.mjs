import test from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {mkdtempSync, rmSync, readFileSync, writeFileSync, appendFileSync, symlinkSync, unlinkSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {join} from 'node:path';
import {seal,grade,required} from './grade.mjs';

const ctx=['1'.repeat(40),'2'.repeat(40),'123','1',...['3','4','5','6'].map(s=>s.repeat(64))];
const rows=['sealed-cli','sealed-provider-check','sealed-media-quality-test','libsealed-crypto.a','libsealed-transport.a']
  .map((name,i)=>String(i).repeat(64)+'  '+name+'\n');
const payload=rows.join('');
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
  writeFileSync(join(dir,'payload.sha256'),change.candidate??payload);
  return [dir,seal(dir,ctx,change.repeat??payload)];
}
test('full nonempty evaluation',()=>{
  assert.equal(required.length,90);
  const [dir,d]=sample('pass',{list:required.slice().reverse()});
  const result=grade(dir,d,ctx);
  assert.equal(result.passed,required.length);
  assert.equal(result.payloadFiles,rows.length);
  assert.equal(result.image,ctx[5]);
  assert.equal(result.repeatImage,ctx[7]);
  assert.equal(result.payloadSha256,result.repeatPayloadSha256);
  const receipt=JSON.parse(readFileSync(join(dir,'receipt.json')));
  assert.equal(receipt.version,2);
  assert.equal(receipt.repeatPayload,payload);
});
test('externally fixed digest and coordinates',()=>{
  const [dir,d]=sample('coordinates');
  assert.throws(()=>grade(dir,'0'.repeat(64),ctx));
  assert.throws(()=>grade(dir,d,ctx.slice(0,-1)));
  assert.throws(()=>grade(dir,d,[...ctx.slice(0,-1),'x'.repeat(64)]));
  for(let i=0;i<ctx.length;++i) {
    const c=ctx.slice();c[i]='9'.repeat(ctx[i].length);
    assert.throws(()=>grade(dir,d,c));
  }
});
for(const [name,bad] of Object.entries({
  differentDigest:payload.replace('4'.repeat(64),'5'.repeat(64)),
  missingOptional:rows.slice(0,-1).join(''),
  differentName:payload.replace('libsealed-transport.a','libsealed-network.a'),
  missingRequired:rows.slice(1).join(''),
  duplicate:payload+rows[0],
  malformed:payload.replace('  sealed-cli',' ../sealed-cli'),
  reordered:rows.slice().reverse().join(''),
  truncated:payload.slice(0,-1)
})) test('refuse independently sealed manifest mismatch '+name,()=>{
  for(const side of ['candidate','repeat']){
    const [dir,d]=sample(name,{[side]:bad});
    assert.throws(()=>grade(dir,d,ctx));
  }
});
test('matching manifests still require unique names, valid checksums and the core payload',()=>{
  for(const invalid of [rows.slice(1).join(''),payload+rows[0],payload.slice(1),payload+'\n']){
    const [dir,d]=sample('both',{candidate:invalid,repeat:invalid});
    assert.throws(()=>grade(dir,d,ctx));
  }
});
test('offline CLI binds both passes even when image IDs coincide',()=>{
  const [dir]=sample('cli');
  unlinkSync(join(dir,'receipt.json'));
  const repeat=join(directory,'repeat.sha256');
  writeFileSync(repeat,payload);
  const args=[...ctx.slice(0,-1),ctx[5]];
  const run=(...params)=>execFileSync(process.execPath,['grade.mjs',...params],
    {cwd:new URL('.',import.meta.url),encoding:'utf8'});
  const pin=run('seal',dir,repeat,...args).trim();
  unlinkSync(repeat);
  const evidence=JSON.parse(run('grade',dir,pin,...args));
  assert.equal(evidence.repeatImage,evidence.image);
  assert.equal(evidence.payloadSha256,evidence.repeatPayloadSha256);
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
