import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';

export const sha=b=>createHash('sha256').update(b).digest('hex');
export function locks(root) {
 const db = new Map();
 for(const folder of ['apps/desktop-tauri','research/openmls','research/openmls/interop','research/pq_zk_admission']) {
   const name='native/'+folder+'/Cargo.lock';
   const text=readFileSync(resolve(root,name),'utf8');
   const blocks=text.split(/^\[\[package\]\]\s*$/m).slice(1);
   assert.equal(blocks.length,text.match(/^\[\[package\]\]/gm).length);
   for(const block of blocks) {
     const find=field=>block.match(new RegExp('^'+field+' = "([^"]+)"$','m'))?.[1] || '';
     const [pkg,v,src,hash]=['name','version','source','checksum'].map(find);
     assert.match(pkg,/^[-A-Za-z0-9_]+$/);assert.match(v,/^[A-Za-z0-9_.+-]+$/);
     const key=[pkg,v,src].join('\t');
     if(src.startsWith('registry+')) {
       assert.equal(src,'registry+https://github.com/rust-lang/crates.io-index');
       assert.match(hash,/^[0-9a-f]{64}$/);
     }else if(src) assert.match(src,/^git\+https:\/\/github\.com\/(?:openmls\/openmls|sus0pid\/mls-rs\.git)\?rev=([a-f0-9]{40})#\1$/);
     if(!db.has(key))db.set(key,{name:pkg,version:v,source:src,sha256:hash,locks:[]});
     const item=db.get(key);
     assert.equal(item.sha256,hash);
     assert(!item.locks.includes(name));
     item.locks.push(name);
   }
 }
 return [...db.entries()].sort((a,b)=>a[0]<b[0]?-1:1).map(x=>x[1]);
}
