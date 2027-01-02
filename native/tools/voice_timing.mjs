import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function stats(rows) {
  const ns = {};
  for (const key of ['wake','backlog','handoff','send','receive','work','processCpu','finish']) {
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

export function report(input, platform) {
  const lines = input.toString().trimEnd().split(/\r?\n/);
  assert.equal(lines.shift(),'run,tick,workers,constraint,qos,wake_ns,start_ns,send_done_ns,done_ns,process_cpu_ns');
  assert.equal(lines.length,7500);
  let prev=0, lastWake=0, width;
  const rows=lines.map((line,i)=>{
    assert.match(line,/^\d+(,\d+){9}$/);
    const fields=line.split(',').map(Number);
    assert(fields.every(Number.isSafeInteger));
    const [run,tick,workers,rt,qos,wake,start,sent,done,processCpu]=fields;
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
    return {workers,rt,qos,wake:wake-due,backlog,handoff,send:sent-start,receive:done-sent,
      work:done-start,processCpu,finish:done-due};
  });
  const total=stats(rows);
  const policy=platform==='darwin' && rows.every(r=>r.rt && r.qos);
  const clock=platform!=='darwin' ? 'steady_clock' : rows.every(r=>r.rt) ? 'mach_wait_until' :
      rows.some(r=>r.rt) ? 'mixed' : 'kqueue_note_critical';
  return {platform,clock,policy,
    workers:width,slots:50,trial:'synthetic 2 of 4, every tenth tick full decode',
    deadline_pass:policy && !total.work_ge_12ms && !total.finish_ge_12ms,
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
