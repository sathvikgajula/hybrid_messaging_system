import { test } from 'node:test';
import assert from 'node:assert/strict';
import { report } from './voice_timing.mjs';

const lines = ['run,tick,workers,constraint,qos,wake_ns,start_ns,send_done_ns,done_ns,process_cpu_ns'];
for (let i=0;i<7500;i++) {
  const t=i%250, due=t*20000000;
  lines.push([1+Math.floor(i/250),t,4,1,1,due,due+2,due+7,due+13,31].join(','));
}
test('complete paced tick sequence and policy required',()=>{
  const valid=lines.join('\n');
  assert(report(valid,'darwin').deadline_pass);
  assert(!report(valid,'linux').deadline_pass);
  assert.equal(report(valid,'darwin').clock,'mach_wait_until');
  const denied=report(valid.replaceAll(',4,1,1,',',4,0,1,'),'darwin');
  assert.equal(denied.clock,'kqueue_note_critical');
  assert(!denied.policy && !denied.deadline_pass);
  assert.equal(report(valid.replace('1,0,4,1,1','1,0,4,0,1'),'darwin').clock,'mixed');
  assert(!report(valid.replace('1,0,4,1,1','1,0,4,0,1'),'darwin').deadline_pass);
  assert.throws(()=>report(lines.slice(0,-1).join('\n'),'darwin'));
  assert.throws(()=>report(valid.replace('1,0,4','1,1,4'),'darwin'));
  assert.throws(()=>report(valid.replace(',0,2,7,13,31',',0,2,14,13,31'),'darwin'));
});
test('overlap and exact 12 ms threshold',()=>{
  const copy=lines.slice();
  copy[1]='1,0,4,1,1,0,0,1,24000000,17000000';
  copy[2]='1,1,4,1,1,21000000,24000001,27000000,32000000,13000000';
  const {total,deadline_pass}=report(copy.join('\n'),'darwin');
  assert(!deadline_pass);
  assert.equal(total.ns.backlog.max,4000000);
  assert.equal(total.ns.handoff.max,2);
  assert.equal(total.work_ge_12ms,1);
  assert.equal(total.finish_ge_12ms,2);
  assert.equal(total.work_fits_but_schedule_misses,1);
  assert.equal(total.late_20ms,1);
});

test('runs and first-crossing clusters never bridge a reset',()=>{
  const sample=lines.slice();
  sample[250]='1,249,4,1,1,4980000000,4980000000,4980000002,4992000000,12';
  sample[251]='2,0,4,1,1,10000000,10000000,10000001,12000000,11';
  sample[252]='2,1,4,1,1,20000000,31999999,32000000,32000001,4';
  const {diagnostic:d}=report(sample.join('\n'),'darwin');
  assert.equal(d.clusters,2);
  assert.equal(d.isolated,1);
  assert.equal(d.adjacent,1);
  assert.deepEqual(d.worst,{run:2,start:0,end:1});
  assert.deepEqual(d.first,{work:1,prior:0,wake:1,handoff:1,met:7497});
});
test('provider allocations veto qualification even when all deadlines fit',()=>{
  const x=lines.map((l,i)=>l+(i?',10,11,0':',tx_cpu_ns,rx_cpu_ns,provider_allocs'));
  const r=report(x.join('\n'),'darwin');
  assert(r.deadline_pass);
  assert.equal(r.total.ns.workerCpu.max,21);
  x[1]=x[1].slice(0,-1)+'1';
  assert(!report(x.join('\n'),'darwin').deadline_pass);
  x[1]=lines[1];
  assert.throws(()=>report(x.join('\n'),'darwin'));
});
