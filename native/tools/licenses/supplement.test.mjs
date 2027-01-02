import assert from 'node:assert/strict';
import {test} from 'node:test';
import {reconcile} from './supplement.mjs';
import {createHash} from 'node:crypto';
const cargo={name:'test',version:'1',checksum:'a'.repeat(64),status:'missing',files:[]};
const npm={name:'test',version:'1',path:'a',integrity:'sha512-'+Buffer.alloc(64).toString('base64'),status:'missing',files:[]};
const input={target:'fixture',cargo:[cargo],npm:[npm,{...npm,path:'b'}]};
const row={...cargo,ecosystem:'cargo',assessment:'declaration only',source:{license:'LICENSE',text:'terms'}};
const ui={...npm,ecosystem:'npm',assessment:'candidate',source:row.source};
test('repeated paths retain identity and declarations remain open',()=>{
  const x=reconcile(input,[row,ui]);
  assert.equal(x.releaseApproved,false);
  assert.equal(x.counts.npm.supplemental,2);
  assert.equal(x.counts.cargo.declaration,1);
  assert.equal(reconcile(input,[ui]).counts.cargo.missing,1);
});
test('refuse ambiguous, damaged, stale and unbound material',()=>{
  for(const list of [[row,row],[{...row,checksum:'b'.repeat(64)}],[{...ui,version:'2'}],
    [{...ui,source:{...ui.source,repo:'test',rev:'b'.repeat(40),manifest:'m',manifestText:'{}',licenseBlob:'0'.repeat(40)}}]])
    assert.throws(()=>reconcile(input,list));
  const file={name:'LICENSE',text:'terms',sha256:createHash('sha256').update('terms').digest('hex')};
  const direct={...input,cargo:[{...cargo,files:[file],status:'review'}]};
  assert.equal(reconcile(direct,[ui]).counts.cargo.direct,1);
  assert.throws(()=>reconcile(direct,[row,ui]));
  file.text='changed';
  assert.throws(()=>reconcile(direct,[ui]));
});
test('Cargo supplements match the recorded upstream revision, path and original bytes',()=>{
  const sha=(s,alg='sha256')=>createHash(alg).update(s).digest('hex');
  const source={...row.source,repo:'team/crate',rev:'b'.repeat(40),
    manifest:'crate/Cargo.toml',manifestText:'[workspace]\n',
    licenseBlob:sha('blob 5\0terms','sha1')};
  const origin={rev:source.rev,manifest:source.manifest,sha256:sha(source.manifestText)};
  const material={...input,cargo:[{...cargo,origin}]};
  assert.equal(reconcile(material,[{...row,source}]).counts.cargo.declaration,1);
  for(const patch of [{rev:'e'.repeat(40)},{manifest:'Cargo.toml'},{manifestText:'[package]'}])
    assert.throws(()=>reconcile(material,[{...row,source:{...source,...patch}}]),/crate origin/);
  assert.throws(()=>reconcile(input,[{...row,source}]),/crate origin/);
});
