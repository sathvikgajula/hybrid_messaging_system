// Induction over the number of committed events. Emit portable SMT-LIB 2
// using --emit to inspect the exact queries or replay in another solver.
import {actions, parameters, input, state, derived, invariant} from './model.mjs';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

const types = [['int','Int'], ['bool','Bool']];
const fields = [...Object.keys(state.int), ...Object.keys(state.bool)];
const names = new Set([...fields, ...Object.keys(derived.int), ...Object.keys(derived.bool), ...input.int, ...input.bool]);
const at = (s,i) => s.replace(/[a-zA-Z][a-zA-Z0-9]*/g, id=>names.has(id)?id+'_'+i:id);
const assertions = terms=>terms.map(t=>'(assert '+t+')').join('\n');
const declare = (kind, sort, i)=>'(declare-const '+at(kind,i)+' '+sort+')';
const lines = ['(set-logic QF_LIA)'];
const expected = [];
actions.forEach((op,i)=>lines.push('(define-fun '+op+' () Int '+i+')'));
for(const [type,sort] of types) for(const id of parameters[type]) lines.push(declare(id,sort,0));
lines.push(assertions([parameters.valid]));

function frame(i){
  for(const [type,sort] of types){
    for(const id of input[type]) lines.push(declare(id,sort,i));
    for(const id of Object.keys(state[type])) lines.push(declare(id,sort,i));
  }
  lines.push(assertions([at(input.valid,i)]));
  for(const [type,sort] of types) for(const [id,value] of Object.entries(derived[type])){
    lines.push('(define-fun '+at(id,i)+' () '+sort+' '+at(value,i)+')');
  }
}
function update(i,initial=false){
  const rules = {...state.int,...state.bool};
  return assertions(fields.map(id=>'(= '+at(id,initial?i:i+1)+' '+at(rules[id][initial?0:1],i)+')'));
}
const assumptions = Object.values(invariant).map(term=>at(term,0));
function query(label,claim,sat=false){
  assert(!expected.some(e=>e.label===label));
  expected.push({label,result:sat?'sat':'unsat'});
  lines.push('; '+label+' expected '+expected.at(-1).result, '(push 1)', assertions([claim]), '(check-sat)', '(pop 1)');
}
frame(0); frame(1);
lines.push('(push 1)',update(0,true));
query('initial state exists','true',true);
for(const [label,term] of Object.entries(invariant))query('base '+label,'(not '+at(term,0)+')');
lines.push('(pop 1)','(push 1)',assertions(assumptions),update(0));
for(const [label,term] of Object.entries(invariant))query('inductive step '+label,'(not '+at(term,1)+')');
const prove=(name,bad)=>query(name,bad);
const same=ids=>'(and '+ids.map(x=>'(= '+at(x,0)+' '+at(x,1)+')').join(' ')+')';
const durable=fields.filter(x=>!['running','dTicket','gTicket','tick'].includes(x));
prove('complementary device order agrees',
  '(and crossing_0 (distinct winner_1 (ite (< peer local) peer local)))');
prove('equal device IDs cannot resolve',
  '(and (= local peer) (or crossing_0 (not deriveLoser_1)))');
prove('exactly one canonical initiator',
  '(and crossing_0 (= (= winner_1 peer) (= winner_1 local)))');
prove('losing derivation never returns',
  '(and (not deriveLoser_0) (or deriveLoser_1 (distinct winner_0 winner_1)))');
prove('no retired key recreation',
  '(and (not deriveLoser_0) (not dKey_0) dKey_1)');
prove('authenticated bound late delivery',
  '(and consume_0 (or newTurn_0 (not exact_0) (not verified_0) (and (not established) (>= slot skipped)) (>= slot budget)))');
prove('deadline and clock rollback retire on lookup',
  '(and lookup_0 (or (< now_0 seen_0) (>= now_0 (+ issued_0 300))) (or charge_0 drain_1 dKey_1))');
prove('event 32 retires the drain',
  '(and charge_0 (= events_0 31) (or drain_1 dKey_1))');
prove('stale concurrent direct write refused',
  '(and (< dTicket_0 events_0) charge_0)');
prove('stale group candidate refused',
  '(and (< gTicket_0 version_0) publish_0)');
prove('direct and group counters never decrease',
  '(or (< dUses_1 dUses_0) (< gUses_1 gUses_0) (< events_1 events_0) (< version_1 version_0))');
prove('unverified input cannot move the ratchet or debit a slot',
  '(and (or (not verified_0) (not exact_0)) (or advance_0 publish_0 crossing_0 charge_0))');
prove('no selected slot accepted twice',
  '(or (and consume_0 (= dUses_0 1)) (and publish_0 (= gUses_0 1)))');
prove('atomic crash leaves durable state unchanged',
  '(and crash_0 (not '+same(durable)+'))');
prove('restart cannot publish staged work',
  '(and (= op_0 Restart) (or charge_0 publish_0 advance_0 crossing_0))');
prove('worker loss invalidates both pending tickets',
  '(and crash_0 (or (>= dTicket_1 0) (>= gTicket_1 0)))');
prove('logical retirement on third advance',
  '(and (>= epoch_1 (+ target 3)) retained_1)');
prove('exposure after retirement cannot newly reveal a slot',
  '(and (or (>= epoch_0 (+ target 3)) (= gUses_0 1)) (not disclosed_0) disclosed_1)');
prove('a retained key is exposed by a live snapshot',
  '(and retained_0 expose_0 (not disclosed_1))');
prove('past disclosure is irreversible',
  '(and disclosed_0 (not disclosed_1))');
prove('fresh honest contribution clears current influence',
  '(and heal_0 (or tainted_1 (and born_0 disclosed_1)))');
prove('absence of fresh contribution preserves influence',
  '(and tainted_0 (not heal_0) (not tainted_1))');
prove('subsequent epochs stay clean until re-exposure',
  '(and (not tainted_0) (not expose_0) (or tainted_1 (and born_0 disclosed_1)))');
prove('group transitions preserve direct custody',
  '(and (or publish_0 advance_0) (not '+same(['dKey','available','winner','deriveLoser','events','dUses','drain'])+'))');
prove('draining preserves group custody',
  '(and (or crossing_0 charge_0) (not '+same(['epoch','version','gUses','head','prior','older','tainted'])+'))');
lines.push('(pop 1)');

// Reachability checks start from the initial state, never an assumed invariant.
// Each event lists both its public inputs and observable effects along the trace.
const witnesses=[
 ['stale writers, two crashes and exact delivery at age two', '(and (= target 0) (= budget 16) established)',
  ['Cross crossing','ReadDrain stageD','Message take (not focused)','Message focused (not charge)',
   'ReadGroup stageG','Rotate advance','Publish (not publish)','Crash','Restart drain','Rotate advance',
   'ReadGroup stageG older','Publish publish','ReadDrain stageD','Message consume','Crash','Restart (= dUses 1) (= gUses 1)']],
 ['retained exposure followed by erasure and healing','(= target 0)',
  ['Rotate advance','Rotate advance','Expose older','Rotate heal','Observe disclosed (not tainted) (not retained)']],
 ['withdrawal at exact deadline after restart','(= budget 16)',
  ['Cross crossing (= now 10)','Crash','Restart (= now 310)','Observe (not drain)']],
 ['exclusive event limit with a live key','(and (= slot 0) (= budget 16) established)',
  ['Cross crossing',...Array(32).fill(['ReadDrain stageD (= now 0)','Receipt charge dKey (= now 0)']).flat(),'Observe (= events 32) (not drain)']],
 ['unseen first turn refused on unestablished frozen session','(and (not established) (= skipped 0))',
  ['Cross crossing','ReadDrain stageD','Message validD newTurn (not charge) (not dKey)']],
 ['cached key and no new derivation across restart','(and (not established) (= skipped 1) (= slot 0))',
  ['Cross crossing','Crash','Restart','ReadDrain stageD','Message consume (not deriveLoser)']],
 ['new epoch protected after temporary exposure','(= target 2)',
  ['Expose','Rotate advance (not honest)','Rotate heal tainted','ReadGroup stageG (not disclosed)','Publish publish']]
];
for(let i=2;i<Math.max(...witnesses.map(w=>w[2].length));i++)frame(i);
for(const [label,params,steps] of witnesses){
  lines.push('(push 1)',update(0,true),assertions([params]));
  for(const [i,step] of steps.entries()){
    const [op,...effects]=step.split(' ');
    assert(actions.includes(op));
    lines.push(assertions([at('(and (= op '+op+') '+effects.join(' ')+')',i)]));
    if(i+1<steps.length)lines.push(update(i));
  }
  query('reachable '+label,'true',true);
  lines.push('(pop 1)');
}
const smt = lines.join('\n')+'\n';
// Treat the checked query set as a reviewable fixture. This pin detects
// divergence, it cannot authenticate simultaneous replacement of this file.
const digest=createHash('sha256').update(smt).digest('hex');
if(process.argv.length===3 && process.argv[2]==='--emit'){
  process.stdout.write(smt);
}else{
  assert.equal(process.argv.length,2,'usage: node check.mjs [--emit]');
  assert.equal(digest,'0f8e7a8ddac9d62bd255cd3b5a00a8c30db223c02c392ad4c84b95ceace981a9','review changed obligations via --emit');
  assert.equal(expected.length,43);
  const options={input:smt,encoding:'utf8',timeout:60000,maxBuffer:1024*1024};
  let run=spawnSync('z3',['-in','-smt2'],options);
  if(run.error?.code==='ENOENT' && process.platform==='linux'){
    const dir=mkdtempSync(join(tmpdir(),'sealed-smt-'));
    try{
      const bin=join(dir,'driver');
      const file=fileURLToPath(new URL('./z3-driver.c',import.meta.url));
      const cc=spawnSync('cc',['-std=c11','-pedantic','-Wall','-Wextra','-Werror',file,'-l:libz3.so.4','-o',bin],{encoding:'utf8',timeout:30000});
      assert.equal(cc.status,0,cc.stderr||String(cc.error));
      run=spawnSync(bin,[],options);
    }finally{rmSync(dir,{recursive:true,force:true});}
  }
  if(run.error)throw run.error;
  assert.equal(run.status,0,[run.stderr,run.stdout].join('\n'));
  if(run.stderr)process.stderr.write(run.stderr);
  const answers=run.stdout.trim().split(/\s+/);
  assert.equal(answers.length,expected.length,run.stdout.slice(0,1024));
  for(const [i,{label,result}] of expected.entries()){
    assert.equal(answers[i],result,label);
    console.log(result,label);
  }
  console.log('SMT-LIB SHA-256',digest);
  console.log(expected.filter(x=>x.result==='unsat').length,'obligations proved,',expected.filter(x=>x.result==='sat').length,'witnesses checked');
}
