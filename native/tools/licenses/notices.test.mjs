import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {npmRows,cargoRows} from './notices.mjs';
import {locks} from './locks.mjs';
function folder(t){
  const dir=mkdtempSync(join(tmpdir(),'notice-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}
test('debug_tree belongs only to the isolated research lock',()=>{
  assert.deepEqual(locks('.').filter(x=>x.name==='debug_tree').map(x=>x.locks),
    [['native/research/openmls/interop/Cargo.lock']]);
});
test('npm exact package, optional absence, notice-only and symlink refusal',t=>{
  const dir=folder(t),pkg=join(dir,'node_modules/@demo/pkg');
  mkdirSync(pkg,{recursive:true});
  const entry={integrity:'sha512-aQ==',version:'1.2.3'};
  writeFileSync(join(dir,'package-lock.json'),JSON.stringify({packages:{
    'node_modules/@demo/pkg':entry,'node_modules/missing':{...entry,optional:true}}}));
  const put=v=>writeFileSync(join(pkg,'package.json'),JSON.stringify({name:'@demo/pkg',version:v,license:'MIT'}));
  put(entry.version);
  writeFileSync(join(pkg,'NOTICE'),'notice');
  assert.deepEqual(npmRows(dir).map(x=>x.status),['missing','optional-absent']);
  writeFileSync(join(pkg,'LICENSE.md'),'source text');
  assert.equal(npmRows(dir)[0].status,'review');
  put('1.2.4');assert.throws(()=>npmRows(dir));
  put(entry.version);symlinkSync('NOTICE',join(pkg,'COPYING'));
  assert.throws(()=>npmRows(dir));
});
test('cargo refuses defaults, mismatched bytes and unbound packages',t=>{
  const dir=folder(t);
  const p={id:'id',name:'a',version:'1',source:'registry',manifest_path:join(dir,'Cargo.toml')};
  const u={crate:p,path:null},l={used_by:[u],text:'license',id:'MIT'};
  const data={crates:[{package:p,license:'MIT'}],licenses:[l]};
  const locked=[{...p,sha256:'a'.repeat(64),locks:['native/apps/desktop-tauri/Cargo.lock']}];
  assert.equal(cargoRows(data,locked)[0].status,'missing');
  u.path=join(dir,'LICENSE');
  writeFileSync(u.path,'different');
  assert.equal(cargoRows(data,locked)[0].status,'missing');
  writeFileSync(u.path,'license');
  assert.equal(cargoRows(data,locked)[0].status,'review');
  assert.throws(()=>cargoRows(data,[]));
});
