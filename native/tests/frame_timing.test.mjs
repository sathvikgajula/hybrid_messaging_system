import test from 'node:test';
import assert from 'node:assert/strict';
import {summary,trial} from '../tools/frame_timing.mjs';

const head='id,capture_us,input_us,encoded_us,encrypted_us,sent_us,fragments,assembled_us,dequeued_us,published_us,polled_us';
const trace=[head,...Array.from({length:90},(_,i)=>[i,i,100,200,250,400,1,300,350,450,501].join(','))].join('\n');
test('capture to poll tolerates assembly during send and counts missing frames',()=>{
  assert.equal(trial(trace).stages.captureToPoll.median,456.5);
  const blank=trace.replace('300,350,450,501',',,,');
  assert.equal(trial(blank).missing,1);
  assert.equal(trial(blank).stages.captureToPoll.n,89);
  assert.deepEqual(summary([5,1,4,3]),{n:4,median:3.5,p90:5,p95:5,p99:5,max:5});
});
test('reject partial observations, time inversion and duplicate source IDs',()=>{
  for(const s of [trace.replace('300,350',',350'),trace.replace('350,450','350,300'),
    trace.replace('1,1,100','0,1,100'),trace.split('\n').slice(0,-1).join('\n')])
    assert.throws(()=>trial(s));
});
