import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {styleInputs,npmRows,cargoRows} from './notices.mjs';
import {manifests} from '../verify_inventory.mjs';
import {execFileSync} from 'node:child_process';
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
  const info=join(dir,'.cargo_vcs_info.json');
  const git={sha1:'1'.repeat(40)};
  writeFileSync(info,JSON.stringify({git,path_in_vcs:'a'}));
  writeFileSync(join(dir,'Cargo.toml.orig'),'example');
  const published=cargoRows(data,locked)[0].origin;
  assert.equal(published.rev,git.sha1);
  assert.equal(published.manifest,'a/Cargo.toml');
  writeFileSync(info,JSON.stringify({git:{...git,dirty:true},path_in_vcs:'a'}));
  assert.equal(cargoRows(data,locked)[0].origin,undefined);
  u.path=join(dir,'LICENSE');
  writeFileSync(u.path,'different');
  assert.equal(cargoRows(data,locked)[0].status,'missing');
  writeFileSync(u.path,'license');
  assert.equal(cargoRows(data,locked)[0].status,'review');
  assert.throws(()=>cargoRows(data,[]));
});

test('every tracked lock participates in the source inventory',()=>{
  const expected=execFileSync('git',['ls-files','native'],{encoding:'utf8'}).split('\n')
    .filter(p=>/\/(Cargo.lock|package-lock.json)$/.test(p)).sort();
  assert.deepEqual(manifests.filter(p=>p.endsWith('.lock')||p.endsWith('package-lock.json')).sort(),expected);
  const crates=locks('.');
  assert(crates.some(c=>c.name==='proptest'&&c.locks.includes('native/research/formal/rust-wire/Cargo.lock')));
});
test('direct CSS imports retain development-only inputs',t=>{
  const dir=folder(t),pkg=join(dir,'node_modules/tailwindcss');
  const inputs=styleInputs('@import "tailwindcss"; @import "./fonts.css";');
  mkdirSync(pkg,{recursive:true});
  writeFileSync(join(dir,'package-lock.json'),JSON.stringify({packages:{
    'node_modules/tailwindcss':{version:'4.3.5',integrity:'sha512-aQ==',dev:true}}}));
  writeFileSync(join(pkg,'package.json'),JSON.stringify({name:'tailwindcss',version:'4.3.5',license:'MIT'}));
  assert.equal(npmRows(dir,inputs)[0].status,'missing');
  writeFileSync(join(pkg,'LICENSE'),'fixture');
  assert.equal(npmRows(dir,inputs)[0].scope,'imported-asset');
  assert.throws(()=>npmRows(dir,styleInputs('@import "@demo/unknown";')));
});
