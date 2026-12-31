import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').trimEnd();
const rows=read('timing.csv').split('\n');
assert.equal(rows.shift(),'trial,mode,elapsed_ms,schedules');
assert.equal(rows.length,40);
const samples={isolated:[],adapter:[]};
for (const [i,row] of rows.entries()) {
  const cols=row.split(',');
  assert.equal(cols.length,4);
  const [trial,mode,elapsed,count]=cols;
  assert.equal(trial,String(1+Math.floor(i/2)));
  assert.equal(mode,i%2 ? 'adapter':'isolated');
  assert.equal(count,i%2 ? '1':'2');
  assert.match(elapsed,/^\d+\.\d{3}$/);
  assert(Number.isFinite(+elapsed)&&+elapsed>0);
  samples[mode].push(+elapsed);
}
for(const [mode,expected] of [['isolated',[232.597,238.2145,242.226,246.953]],
                              ['adapter',[280.707,285.356,312.862,315.242]]]){
  const t=samples[mode].sort((a,b)=>a-b);
  const stats=[t[0],(t[9]+t[10])/2,t[18],t[19]];
  assert.deepEqual(stats,expected);
  console.log(mode,'min, median, p95, max (ms)',stats);
}
const tests=read('tests.txt');
assert.equal((tests.match(/Passed/g)||[]).length,8);
assert.match(tests,/test result: ok\. 2 passed; 0 failed/);
for(const first of ['true','false']) assert(tests.includes(
  'PASS isolated suite=0x0021 openmls_commit_first='+first+' final_epoch=8 members=3'));
assert(tests.endsWith('PASS adapter suite=0x0021 verified_binding=true before_rename=1 after_sync=2 final_epoch=5'));
const checks=read('controls.txt');
assert.equal((checks.match(/^✔ /gm)||[]).length,30);
assert.equal((checks.match(/^ℹ fail 0$/gm)||[]).length,2);
console.log('PASS local record consistency only');
