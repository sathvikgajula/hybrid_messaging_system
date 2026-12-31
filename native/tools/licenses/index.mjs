// Reconstruct the declaration index from the pinned sources. No installation,
// network requests, build scripts, checkout writes or package code execution.
import {locks,sha} from './locks.mjs';
import {readFileSync,existsSync,writeFileSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {join} from 'node:path';

const [src,out,openmls,mlsrs,...caches]=process.argv.slice(2);
assert(caches.length,'arguments: source out-directory openmls-git mls-rs-git crate-cache ...');
const packages=locks(src);
const issues=[];
function fields(data){
 const body=data.toString().replace(/\r/g,'').split(/^\[package\] *$/m)[1]?.split(/^\[/m)[0]??'';
 const find=k=>body.match(new RegExp('^'+k+'\\s*=\\s*"([^"]+)"[ \\t]*$','m'))?.[1]??'';
 return {id:find('name'),v:find('version'),declared:find('license'),file:find('license-file')};
}
const git=new Map();
for(const item of packages){
 const {source,name,version,sha256,locks:paths}=item;
 let manifest,where;
 if(sha256){
   const base=name+'-'+version;
   const archive=caches.map(dir=>join(dir,base+'.crate')).find(f=>existsSync(f)&&sha(readFileSync(f))===sha256);
   if(!archive){issues.push(base);continue}
   const raw=readFileSync(archive);
   assert.equal(sha(raw),sha256);
   where=base+'/Cargo.toml';
   manifest=execFileSync('tar',['-xzOf','-',where],{input:raw,maxBuffer:4*1024*1024});
 }else if(source){
   const rev=source.split('#')[1];
   if(!git.has(rev)){
     const folder=source.includes('/openmls/')?openmls:mlsrs;
     const env={...process.env,GIT_ALLOW_PROTOCOL:'',GIT_NO_LAZY_FETCH:'1',
       GIT_TERMINAL_PROMPT:'0',GIT_NO_REPLACE_OBJECTS:'1'};
     const call=(...args)=>execFileSync('git',['-C',folder,...args],{env});
     assert.equal(call('rev-parse',rev+'^{commit}').toString().trim(),rev);
     const all=call('ls-tree','--name-only','-r','-z',rev).toString().split('\0')
       .filter(p=>/^[-A-Za-z0-9_.\/]+\/Cargo.toml$/.test(p));
     git.set(rev,all.map(path=>[path,call('show',rev+':'+path)]));
   }
   const matches=git.get(rev).filter(([path,data])=>fields(data).id===name && fields(data).v===version);
   assert.equal(matches.length,1,name);
   [where,manifest]=matches[0];
 }else{
   assert.equal(paths.length,1);
   where=paths[0].replace(/lock$/,'toml');
   manifest=readFileSync(join(src,where));
 }
 const {id,v,declared,file}=fields(manifest);
 assert.equal(id,name,name);assert.equal(v,version,name);
 Object.assign(item,{manifest:where,manifestSha256:sha(manifest),declaration:declared||null,licenseFile:file||null});
}
if(issues.length)throw Error('Supply the locked archives for '+issues.join(', '));
const serialized=JSON.stringify(packages,null,2)+'\n';
writeFileSync(join(out,'cargo-declarations.json'),serialized,{flag:'wx'});
console.log('Pinned cargo metadata:',packages.length,'rows,',packages.filter(p=>p.declaration).length,'declarations');
console.log('Review exceptions:',packages.filter(p=>!p.declaration).map(p=>p.name+':'+(p.licenseFile||'unspecified')));
console.log(sha(serialized),' cargo-declarations.json');
