import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function stats(rows) {
  const ns = {};
  const fields=['wake','backlog','handoff','send','receive','work','processCpu','finish'];
  if (rows[0].workerCpu!==undefined) fields.push('txCpu','rxCpu','workerCpu');
  for (const key of fields) {
    const sorted = rows.map(r=>r[key]).sort((a,b)=>a-b);
    const pct = q => sorted[Math.ceil(sorted.length*q/100)-1];
    ns[key]={median:pct(50),p90:pct(90),p95:pct(95),p99:pct(99),max:pct(100)};
  }
  const count = predicate => rows.filter(predicate).length;
  return {ticks:rows.length, ns, work_ge_12ms:count(r=>r.work>=12000000),
    finish_ge_12ms:count(r=>r.finish>=12000000),
    late_20ms:count(r=>r.finish>20000000),cpu_alone_exceeds_capacity:count(r=>r.processCpu>=r.workers*12000000),
    work_fits_but_schedule_misses:count(r=>r.work<12000000 && r.finish>=12000000)};
}

// Attribution is by first crossing. Backlog and wake overlap, so they
// must never be summed. Do not carry an overrun across a new 250-tick run.
function diagnose(rows) {
  const limit=12000000;
  const first={work:0,prior:0,wake:0,handoff:0,met:0};
  let clusters=0, longest=0, consecutive=0, isolated=0, overlap=0;
  const byRun=Array(30).fill(0), byPhase=Array(10).fill(0);
  let worst=null, priorMiss=false, adjacent=0;
  function end() {
    if(consecutive===1) ++isolated;
    consecutive=0;
    priorMiss=false;
  }
  rows.forEach((r,i)=>{
    const run=Math.floor(i/250),tick=i%250;
    if(!tick) end();
    if(r.work<limit && r.work+r.wake>=limit && r.work+r.backlog>=limit) ++overlap;
    const key=r.work>=limit?'work':r.work+r.backlog>=limit?'prior':
      r.work+r.wake>=limit?'wake':r.finish>=limit?'handoff':'met';
    ++first[key];
    if(key==='met'){ end(); return; }
    if(priorMiss) ++adjacent;
    priorMiss=true;
    ++byRun[run];
    ++byPhase[Math.floor(tick/25)];
    if(!consecutive) ++clusters;
    if(++consecutive>longest) {
      longest=consecutive;
      worst={run:run+1,start:tick+1-longest,end:tick};
    }
  });
  end();
  assert.equal(clusters+adjacent,rows.length-first.met);
  return {first,overlap,clusters,longest,worst,isolated,adjacent,byRun,byPhase};
}

export function report(input, platform) {
  const lines = input.toString().trimEnd().split(/\r?\n/);
  const header=lines.shift();
  const legacy='run,tick,workers,constraint,qos,wake_ns,start_ns,send_done_ns,done_ns,process_cpu_ns';
  const extended=header===legacy+',tx_cpu_ns,rx_cpu_ns,provider_allocs';
  assert(extended || header===legacy);
  assert.equal(lines.length,7500);
  let prev=0, lastWake=0, width;
  const rows=lines.map((line,i)=>{
    assert.match(line,extended?/^\d+(,\d+){12}$/:/^\d+(,\d+){9}$/);
    const fields=line.split(',').map(Number);
    assert(fields.every(Number.isSafeInteger));
    const [run,tick,workers,rt,qos,wake,start,sent,done,processCpu,txCpu,rxCpu,alloc]=fields;
    if(extended) assert(txCpu>0 && rxCpu>0 && Number.isSafeInteger(txCpu+rxCpu));
    assert.equal(run,Math.floor(i/250)+1);
    assert.equal(tick,i%250);
    width ??= workers;
    assert(workers===width && workers>=1 && workers<=8 && rt<=1 && qos<=1);
    if (!tick) prev=lastWake=0;
    const due=tick*20000000;
    assert(wake>=due && wake>=lastWake && start>=wake && start>=prev && sent>start && done>sent && processCpu>0);
    const backlog=Math.max(0,prev-due);
    // Waiting for the prior tick can overlap waiting for the hardware clock.
    const handoff=start-Math.max(wake,prev);
    prev=done;
    lastWake=wake;
    return {workers,rt,qos,...(extended?{txCpu,rxCpu,workerCpu:txCpu+rxCpu,alloc}:{}),wake:wake-due,backlog,handoff,send:sent-start,receive:done-sent,
      work:done-start,processCpu,finish:done-due};
  });
  const total=stats(rows);
  const policy=platform==='darwin' && rows.every(r=>r.rt && r.qos);
  const clock=platform!=='darwin' ? 'steady_clock' : rows.every(r=>r.rt) ? 'mach_wait_until' :
      rows.some(r=>r.rt) ? 'mixed' : 'kqueue_note_critical';
  const providerAllocations=extended?rows.reduce((a,r)=>a+r.alloc,0):null;
  assert(providerAllocations===null || Number.isSafeInteger(providerAllocations));
  return {platform,clock,policy,providerAllocations,diagnostic:diagnose(rows),
    workers:width,slots:50,trial:'synthetic 2 of 4, every tenth tick full decode',
    deadline_pass:policy && (!extended || providerAllocations===0) && !total.work_ge_12ms && !total.finish_ge_12ms,
    csv_sha256:digest(input),total,rotate:stats(rows.filter((_,i)=>i%250===125)),
    probes:stats(rows.filter((_,i)=>i%10===0)),
    runs:Array.from({length:30},(_,i)=>stats(rows.slice(i*250,i*250+250)))};
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [, ,csv,binary,strict]=process.argv;
  assert(binary && (!strict || strict==='--strict'));
  const result=report(readFileSync(csv),process.platform);
  console.log(JSON.stringify({...result,exe_sha256:digest(readFileSync(binary)),
    checkout:process.env.GITHUB_SHA,run:process.env.GITHUB_RUN_ID,attempt:process.env.GITHUB_RUN_ATTEMPT}));
  if (strict && !result.deadline_pass) process.exitCode=1;
}
