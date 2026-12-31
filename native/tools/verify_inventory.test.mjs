import {test} from 'node:test';
import assert from 'node:assert/strict';
import {manifests,sha256,verifyInventory} from './verify_inventory.mjs';

function example(){
  const installed=[['bin/fixture',sha256('test binary')],['lib/a',sha256('library')]];
  const entries=[...manifests.map(name=>[name,sha256(name)]),['installed/lib/a',installed[1][1]],['installed/bin/fixture',installed[0][1]]];
  const native=['.github/workflows/test.yml','native/CMakeLists.txt',
    'native/research/openmls/Cargo.lock','native/research/pq_zk_admission/Cargo.lock',
    'native/research/tink_helper/CMakeLists.txt'];
  const properties=native.map(path=>({name:'sealed:manifest_sha256:'+path,value:sha256(path)}));
  const components=entries.map(([name,content])=>({type:'file',name:'/'+name,hashes:[{alg:'SHA-256',content}]}));
  const files=entries.map(([fileName,checksumValue])=>({fileName,checksums:[{algorithm:'SHA256',checksumValue}]}));
  const docs={
    'native.cdx.json':{metadata:{properties},components:[{}]},
    'dependencies.cdx.json':{components},
    'dependencies.spdx.json':{packages:[{}],files}
  };
  return {files,properties,components,installed,check:()=>verifyInventory(p=>p,installed,p=>docs[p])};
}

test('complete fixture binds the declared inputs and installed bytes',()=>example().check());
for(const [name,change] of [
  ['missing executable digest',x=>x.files.at(-1).checksums=[]],
  ['placeholder digest',x=>x.files.at(-1).checksums[0].checksumValue='0'.repeat(64)],
  ['duplicate SPDX input',x=>x.files.push(x.files[0])],
  ['unlisted input',x=>x.files[0].fileName='extra-file'],
  ['missing lockfile',x=>x.components.shift()],
  ['duplicate CycloneDX input',x=>x.components.push(x.components[0])],
  ['ambiguous digest',x=>x.components[0].hashes.push(x.components[0].hashes[0])],
  ['changed build input',x=>x.properties[4].value=sha256('changed')],
  ['duplicate installed entry',x=>x.installed.push(x.installed[0])]
]) test('reject '+name,()=>{
  const x=example();
  change(x);
  assert.throws(x.check,assert.AssertionError);
});
