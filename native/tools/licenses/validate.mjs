import {declarations} from './reconcile.mjs';
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';

const [src,dir,scan,mode]=process.argv.slice(2);
assert(src && dir && scan && ['--create','--verify'].includes(mode));
const data=declarations(src,dir,readFileSync(scan,'utf8'));
for(const [name,expected] of [['declarations.tsv',data.bytes],['coverage.json',JSON.stringify(data.counts,null,2)+'\n']]){
  const path=resolve(dir,name);
  if(mode==='--create')writeFileSync(path,expected,{flag:'wx'});
  else assert(readFileSync(path,'utf8')===expected,'declaration reconciliation mismatch '+name);
}
console.log(JSON.stringify(data.counts));
