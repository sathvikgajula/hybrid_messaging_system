import {pathToFileURL} from 'node:url';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

export function summarize(text) {
 const rows=text.trimEnd().split('\n');
 assert.equal(rows.shift(),'pair,position,mode,wall_ns');
 assert.equal(rows.length,40);
 const values={fixture:[],token:[]};
 rows.forEach((line,i)=>{
   const [pair,position,mode,time,...extra]=line.split(',');
   assert(!extra.length && pair===String(Math.floor(i/2)+1) && position===String(i%2+1));
   assert.equal(mode,(Number(pair)+Number(position))%2===0?'fixture':'token');
   assert(/^[1-9]\d*$/.test(time)&&Number.isSafeInteger(Number(time)));
   values[mode].push(Number(time)/1e6);
 });
 function aggregate(xs){
   const s=[...xs].sort((a,b)=>a-b);
   return {median:(s[9]+s[10])/2,p95:s[18],maximum:s[19]};
 }
 return {
   fixtureMs:aggregate(values.fixture),
   tokenMs:aggregate(values.token),
   pairedRatio:aggregate(values.token.map((n,i)=>n/values.fixture[i]))
 };
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url && process.argv[2]){
 console.log(JSON.stringify(summarize(readFileSync(process.argv[2],'utf8'))));
}
