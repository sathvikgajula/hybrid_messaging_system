import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {verify} from './verify.mjs';

test('merged qualification records agree',()=>verify());
for(const [condition,file,edit] of [
  ['wrong parent','replay.json',x=>x[4].parent=x[0].parent],
  ['missing check result','pr-195.json',x=>x.runs[0].checks.pop()],
  ['staged job requested early','pr-195.json',x=>{
    const jobs=x.runs[0].checks;
    jobs.find(j=>j.name.includes('native-profile (macos')).requested=jobs[0].requested;
  }],
  ['different checkout','pr-195.json',x=>x.runs[1].reports[3].commit=x.testMerge],
  ['repeated producer','pr-195.json',x=>x.runs[1].checks[0]=x.runs[0].checks[0]],
  ['different archive','pr-195.json',x=>x.runs[0].reports[2].artifact++],
  ['repeated protocol','pr-195.json',x=>x.runs[0].reports[3].protocols[1].protocol='h2'],
  ['absent impairment','pr-195.json',x=>x.runs[0].reports[3].drops=0],
  ['timeout above bound','pr-195.json',x=>x.runs[0].reports[3].protocols[0].recoveryNs=10000000001],
  ['first or last second starved','measurements.json',x=>x[0].macOS.nativePoll.worstGapMs=1000],
  ['missing relay deliveries','measurements.json',x=>x[1].Linux.relay['50'].verified--],
  ['incomplete transfer','measurements.json',x=>delete x[0].Linux.seconds.reconstruct_and_decrypt]
])test('reject '+condition,()=>{
  assert.throws(()=>verify(name=>{
    const copy=JSON.parse(readFileSync(new URL(name,import.meta.url)));
    if(name===file)edit(copy);
    return copy;
  }),assert.AssertionError);
});
