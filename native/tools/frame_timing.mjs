// Single-host monotonic timings. Assembly can precede send() return.
// Never subtract the latter as if it were the sender's egress timestamp.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

export function summary(samples){
  const sorted=samples.slice().sort((a,b)=>a-b);
  assert(sorted.length && sorted.every(n=>Number.isSafeInteger(n)&&n>=0));
  const at=p=>sorted[Math.ceil(sorted.length*p/100)-1];
  const mid=sorted.length>>1;
  return {n:sorted.length,median:(sorted[mid]+sorted[(sorted.length-1)>>1])/2,
    p90:at(90),p95:at(95),p99:at(99),max:sorted.at(-1)};
}

export function startup(csv){
  const rows=csv.trim().split(/\r?\n/).map(line=>{
    const [,setup,first]=/^encoder_startup_us,([1-9]\d*),([1-9]\d*)$/.exec(line)??[];
    assert(+setup<+first);
    return [+setup,+first];
  });
  assert(rows.length>=30);
  return {unit:'us',encoderSetup:summary(rows.map(r=>r[0])),
    encoderStartToFirstPoll:summary(rows.map(r=>r[1]))};
}

export function trial(csv){
  const lines=csv.trim().split(/\r?\n/);
  assert.equal(lines.shift(),'id,capture_us,input_us,encoded_us,encrypted_us,sent_us,fragments,assembled_us,dequeued_us,published_us,polled_us');
  assert.equal(lines.length,90);
  const stages={prepare:[],encode:[],protect:[],send:[],protectEndToAssembly:[],
    queue:[],decodeAndPublish:[],waitForPoll:[],captureToPoll:[]};
  const num=t=>{assert.match(t,/^(0|[1-9]\d*)$/);assert(Number.isSafeInteger(Number(t)));return Number(t);};
  let last=-1,missing=0;
  for(const [index,line] of lines.entries()){
    const cells=line.split(',');
    assert.equal(cells.length,11);
    const [id,start,input,encoded,protectedAt,sent,fragments]=cells.slice(0,7).map(num);
    assert(id===index && start>last && fragments>0);
    last=start;
    stages.prepare.push(input-start);
    stages.encode.push(encoded-input);
    stages.protect.push(protectedAt-encoded);
    stages.send.push(sent-protectedAt);
    if(cells.slice(7).every(t=>!t)){missing++; continue;}
    const [assembled,dequeued,published,polled]=cells.slice(7).map(num);
    stages.protectEndToAssembly.push(assembled-protectedAt);
    stages.queue.push(dequeued-assembled);
    stages.decodeAndPublish.push(published-dequeued);
    stages.waitForPoll.push(polled-published);
    stages.captureToPoll.push(polled-start);
  }
  assert(missing<=70);
  return {missing,stages:Object.fromEntries(Object.entries(stages).map(([k,v])=>[k,summary(v)]))};
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const paths=process.argv.slice(2);
  if(paths[0]==='--startup'){
    assert.equal(paths.length,2);
    console.log(JSON.stringify(startup(readFileSync(paths[1],'utf8'))));
  }else{
    assert(paths.length>=30 && new Set(paths).size===paths.length);
    const runs=paths.map(p=>trial(readFileSync(p,'utf8')));
    const medians=Object.fromEntries(Object.keys(runs[0].stages).map(k=>
      [k,summary(runs.map(t=>t.stages[k].median*2))]));
    for(const s of Object.values(medians))
      for(const k of ['median','p90','p95','p99','max'])s[k]/=2;
    console.log(JSON.stringify({unit:'us',endpoint:'native_poll',medians,runs}));
  }
}
