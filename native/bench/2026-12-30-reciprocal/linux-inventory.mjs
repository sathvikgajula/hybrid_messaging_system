// Inventory the retained Linux files for this particular staged PR attempt.
// Does not make a verdict on any PR or authorize a merge.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {begin,verify} from '../../tools/transport_evidence.mjs';
import {coordinates,checkArtifact,slug} from '../2026-12-30-interop/jobs.mjs';

const run=52899962549, head='302bb0c16e6882e5187b275135c4aee1e27dbf15';
const commit='8e4255f29bf414e68b6b1619572d5a1e5e88beee';
const base='608e6c60a49221e8ecba9e50f4aecdf1bfb34c12';
const root=resolve(process.argv[2]);
const git=(...args)=>execFileSync('git',['--git-dir='+root+'/integration.git',...args]);
assert.equal(git('show','-s','--format=%P',commit).toString().trim(),base+' '+head);
const path='deploy/controlled/netns_blackout_check.sh';
const hash=b=>createHash('sha256').update(b).digest('hex');
const read=file=>JSON.parse(readFileSync(resolve(root,String(run),file+'.json'),'utf8'));
const info=read('run');
coordinates(info,{id:run,attempt:info.run_attempt,head,branch:'v3/client-lost-reply',commit,base});
const {jobs}=read('jobs'),{artifacts}=read('artifacts');
const rows=[];
for(const [id,ctx,name,profiles] of [
  [163772068464,'python-free-product-verify','sealed-product-transport',['product']],
  [163774506987,'native-profile (ubuntu-24.04)','sealed-ubuntu-24.04-X64',['native','san','netem']]
]) {
  const subset=jobs.filter(j=>j.id===id);
  assert.equal(subset.length,1);
  const j=subset[0];
  assert.equal(j.run_id,run);
  assert.equal(j.head_sha,head);
  assert.equal(j.head_branch,info.head_branch);
  assert.equal(j.run_attempt,1);
  assert.equal(j.name,ctx);
  assert.equal(j.conclusion,'success');
  assert.deepEqual(j.labels,['ubuntu-24.04']);
  assert(j.runner_id>0 && j.steps.length);
  const retained=artifacts.filter(a=>a.name===name);
  assert.equal(retained.length,1);
  const a=retained[0];
  checkArtifact(a,j);
  const zip=resolve(root,String(run),a.id+'.zip');
  assert.equal(a.digest,'sha256:'+hash(readFileSync(zip)));
  const unzip=(...args)=>execFileSync('unzip',args,{maxBuffer:128*1024*1024});
  const files=unzip('-Z1',zip).toString().trim().split('\n');
  assert.equal(new Set(files).size,files.length);
  const prod=profiles.length===1,prefix=prod?'':'linux-x64/';
  const get=f=>{
    assert(/^[\w.-]+$/.test(f) && files.includes(prefix+f));
    return unzip('-p',zip,prefix+f);
  };
  if(!prod) {
    const sums=get('SHA256SUMS.txt').toString().trim().split('\n').map(line=>{
      const [,sha,f]=/^([a-f0-9]{64}) [ *]([\w.-]+)$/.exec(line);
      assert.equal(hash(get(f)),sha);
      return prefix+f;
    });
    assert.deepEqual(sums.sort(),files.filter(f=>f!==prefix+'SHA256SUMS.txt').sort());
  }
  const lines=read(id+'.reports');
  assert.deepEqual(lines.map(x=>x.profile),profiles);
  assert.deepEqual(files.filter(x=>x.includes('mailbox-')&&x.endsWith('.json')).sort(),
    profiles.map(p=>prefix+'mailbox-'+p+'.json').sort());
  for(const x of lines) {
    const {nonce,trace,protocols,loss,...meta}=x;
    const {profile,sha256}=meta;
    assert.deepEqual(meta,{version:1,repository:slug,run:String(run),attempt:'1',
      job:prod?ctx:'native-profile',commit,os:'Linux',arch:'X64',profile,sha256});
    const data=get('mailbox-'+profile+'.json');
    assert.equal(data.toString(),JSON.stringify(x,null,2)+'\n');
    assert.equal(begin(meta,nonce),trace+':'+nonce);
    const impaired=profile==='netem';
    if(impaired||profile==='native') {
      for(const exe of ['sealed-authority-node','sealed-witness-node','sealed-mailbox-node'])
        assert.equal(hash(get(exe)),sha256['build/native/'+exe]);
    }
    if(impaired) {
      assert.equal(sha256[path],hash(git('show',commit+':'+path)));
      assert.deepEqual(verify(meta,trace+':'+nonce,get('netns_blackout.log').toString(),'build/native'),x);
    } else assert.equal(loss,undefined);
    assert.deepEqual(protocols.map(p=>p.protocol),['h2','h3']);
    const budget=impaired?10000:750;
    for(const p of protocols) {
      assert.equal(p.mode,impaired?'netem':'loopback');
      assert.equal(p.budgetMs,budget);
      assert(Number.isSafeInteger(p.stalledNs) && p.stalledNs>=(budget-1)*1e6 &&
        p.stalledNs<(budget+Math.floor(budget/4))*1e6);
      assert(Number.isSafeInteger(p.recoveryNs) && p.recoveryNs>0 && p.recoveryNs<=budget*1e6);
      assert.equal(p.recovered,p.initial);
      assert.equal(p.negotiated,p.pin);
    }
    rows.push({profile,job:id,artifact:a.id,digest:a.digest,report:hash(data),drops:loss?.drops,
      protocols:protocols.map(({protocol,stalledNs,recoveryNs})=>({protocol,stalledNs,recoveryNs}))});
  }
}
console.log(JSON.stringify({scope:'Linux inventory only',run,commit,rows},null,2));
