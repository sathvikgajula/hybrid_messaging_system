import {locks,sha} from './locks.mjs';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';

// The enclosed index records package declarations, not an interpretation of terms.
// Re-run index.mjs against pinned archives to authenticate upstream manifests.
export function declarations(src,dir,tsv) {
 const all=JSON.parse(readFileSync(resolve(dir,'cargo-declarations.json')));
 const strip=({manifest,manifestSha256,declaration,licenseFile,...rest})=>rest;
 assert.deepEqual(all.map(strip),locks(src));
 const seen=new Set();
 const key=(pkg,v)=>pkg+'\t'+v;
 const unique=new Map();
 for(const p of all) {
   const k=key(p.name,p.version);
   assert(!unique.has(k));
   unique.set(k,p);
   for(const field of [p.manifest,p.declaration,p.licenseFile])
     if(field!==null)assert.match(field,/^[ -~]+$/);
   assert.match(p.manifestSha256,/^[a-f0-9]{64}$/);
   if(!p.source){
     assert.equal(p.locks.length,1);
     assert.equal(p.manifest,p.locks[0].replace(/lock$/,'toml'));
     assert.equal(p.manifestSha256,sha(readFileSync(resolve(src,p.manifest))));
   }
   if(p.sha256)assert.equal(p.manifest,p.name+'-'+p.version+'/Cargo.toml');
 }
 const lines=tsv.trimEnd().split('\n');
 assert.equal(lines.shift(),'source\tname\tversion\tscope_or_type\tdeclared_license');
 const result=['source\tname\tversion\tscope_or_type\tscanner_declaration\tcargo_declaration\tmanifest_sha256'];
 const gaps=[];
 const raw=[];
 for(const line of lines){
   const cells=line.split('\t');
   assert.equal(cells.length,5);
   const [source,name,version,scope,license]=cells;
   const k=key(name,version),p=scope==='rust-crate'||(source==='native'&&scope==='excluded')?unique.get(k):null;
   if(scope==='rust-crate') {
     assert(p,'unbound crate '+name);
     seen.add(k);
   }
   if(license==='NOASSERTION'){
     raw.push(line);
     if(!p?.declaration)gaps.push([name,version]);
   }
   result.push([line,p?.declaration||'NOASSERTION',p?.manifestSha256||''].join('\t'));
 }
 assert.equal(seen.size,unique.size);
 const declarations=all.filter(x=>x.declaration).length;
 const counts={locked:all.length,declared:declarations,registry:all.filter(x=>x.sha256).length,git:all.filter(x=>x.source.startsWith('git+')).length,rows:lines.length,scannerGaps:raw.length,remaining:gaps.length,withoutDeclaration:[...new Set(gaps.map(x=>x.join(' ')))].sort()};
 return {bytes:result.join('\n')+'\n',counts};
}
