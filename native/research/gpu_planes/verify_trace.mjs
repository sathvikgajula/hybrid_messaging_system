import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

const bytes=readFileSync(process.argv[2]);
const trials=bytes.toString().trimEnd().split('\n');
const out={count:0,frames:0,repaired:0,trace:createHash('sha256').update(bytes).digest('hex')};
const series={encode:[],network:[],decode:[],total:[]};
const worst=[];
for(let i=0; i<30; i++){
  let max=0;
  for(let j=0;j<30;j++){
    const line=trials.shift();
    assert.match(line,/^avc_us,\d+,\d+,\d+,\d+$/);
    const [index,a,b,c]=line.split(',').slice(1).map(Number);
    assert.equal(index,j);
    assert(Number.isSafeInteger(c) && b>=a && c>=b);
    series.encode.push(a);
    series.network.push(b-a);
    series.decode.push(c-b);
    series.total.push(c);
    max=Math.max(max,c);
    out.frames++;
  }
  worst.push(max);
  const decoded=trials.shift().match(/^software=OpenH264 frames=30 keys=3 packets=30 black=(\d+) white=(\d+) hardware=unmeasured$/);
  assert(decoded && +decoded[1]>=15 && +decoded[2]>=5 && +decoded[1]+ +decoded[2]===30);
  assert.match(trials.shift(),/^avc_datagrams=45 erased_and_repaired=15 feedback=30 early_data=off streams=0$/);
  out.count++;
  out.repaired+=15;
}
assert.equal(trials.length,0);
function summary(values) {
  values.sort((a,b)=>a-b);
  const [median,p90,p95,p99,max]=[50,90,95,99,100].map(n=>values[Math.ceil(n*values.length/100)-1]);
  return {median,p90,p95,p99,max};
}
out.microseconds=Object.fromEntries(Object.entries(series).map(([k,v])=>[k,summary(v)]));
out.perRunMaxMicroseconds=summary(worst);
console.log(JSON.stringify(out,null,2));
