// Offline recheck of GitHub-supplied metadata, original producer reports
// and retained ZIPs for these two runs. Inputs and limitations in README.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {begin,verify} from '../../tools/transport_evidence.mjs';
const [dir,run,commit,...ids]=process.argv.slice(2);
const pr = run === '52490548306';
const main = '608e6c60a49221e8ecba9e50f4aecdf1bfb34c12';
const head = pr ? '7b9087302530665f2b22a49f6775e02de93486b0' : main;
assert(pr || run === '52481163591');
assert.equal(commit,pr ? '7090b3c40d9f5696df7af1f3719a3c8bc6d4c774' : main);
assert.deepEqual(ids.slice(0,2),pr ? ['162387315260','162387315938'] : ['162355790844','162355790840']);
if (!pr) assert.equal(ids[2],'162355790977');
assert(ids.length === 2 || ids.length === 3);
const git = (...args) => execFileSync('git',['--git-dir='+dir+'/integration.git',...args]);
assert(git('show',commit+':native/tools/transport_evidence.mjs').equals(
  readFileSync(new URL('../../tools/transport_evidence.mjs',import.meta.url))));
if (pr) assert.equal(git('show','-s','--format=%P',commit).toString().trim(),main+' '+head);
const hash=b=>createHash('sha256').update(b).digest('hex');
const script='deploy/controlled/netns_blackout_check.sh';
const raw=git('show',commit+':'+script);
process.chdir(dir+'/'+run);
const read=f=>JSON.parse(readFileSync(f,'utf8'));
const {jobs}=read('jobs.json'),{artifacts}=read('artifacts.json');
const seen=new Set(),summary=[];
for(const id of ids){
  const j=jobs.find(j=>String(j.id)===id);
  assert(j && j.conclusion==='success' && String(j.run_id)===run && j.runner_id>0);
  assert.equal(j.head_sha,head);
  assert.equal(j.workflow_name,'Hybrid Messaging CI');
  assert(j.steps.length > 0);
  const prod=j.name==='python-free-product-verify',mac=j.name==='native-profile (macos-15)';
  assert(prod||mac||j.name==='native-profile (ubuntu-24.04)');
  assert.deepEqual(j.labels,[mac?'macos-15':'ubuntu-24.04']);
  const name=prod?'sealed-product-transport':mac?'sealed-macos-15-ARM64':'sealed-ubuntu-24.04-X64';
  const as=artifacts.filter(x=>x.name===name);assert.equal(as.length,1);const a=as[0];
  assert.equal(String(a.workflow_run.id),run); assert.equal(a.workflow_run.head_sha,j.head_sha);
  assert(Number.isSafeInteger(a.id) && a.id > 0);
  const zip=a.id+'.zip';
  assert.equal('sha256:'+hash(readFileSync(zip)),a.digest);
  const readZip=(...args)=>execFileSync('unzip',args,{maxBuffer:128*1024*1024});
  const files=readZip('-Z1',zip).toString().trim().split('\n');
  assert.equal(new Set(files).size,files.length);
  const prefix=prod?'':mac?'macos-arm64/':'linux-x64/';
  const get=f=>{assert(/^[\w.-]+$/.test(f)&&files.includes(prefix+f));return readZip('-p',zip,prefix+f)};
  const logs=read(id+'.reports.json');
  const profiles=prod?['product']:mac?['native']:['native','san','netem'];
  assert.deepEqual(logs.map(x=>x.profile),profiles);
  assert.deepEqual(files.filter(x=>x.includes('mailbox-')&&x.endsWith('.json')).sort(),profiles.map(p=>prefix+'mailbox-'+p+'.json').sort());
  if(!prod){
    const manifest=get('SHA256SUMS.txt').toString().trim().split('\n').map(row=>{const [,digest,f]=/^([a-f\d]{64}) [ *]([\w.-]+)$/.exec(row); assert.equal(hash(get(f)),digest);return prefix+f});
    assert.deepEqual(manifest.sort(),files.filter(f=>f!==prefix+'SHA256SUMS.txt').sort());
  }
  for(const x of logs){
    const {nonce,trace,protocols,loss,...meta}=x;const {profile,sha256}=meta;
    const netem=profile==='netem'; const b='build/'+(netem?'native':profile)+'/';
    assert.deepEqual(meta,{version:1,repository:'sathvikgajula/hybrid_messaging_system',run,attempt:String(j.run_attempt),job:prod?j.name:'native-profile',commit,os:mac?'macOS':'Linux',arch:mac?'ARM64':'X64',profile,sha256});
    assert.equal(get('mailbox-'+profile+'.json').toString(),JSON.stringify(x,null,2)+'\n');
    assert.equal(begin(meta,nonce),trace+':'+nonce);
    assert(!seen.has(trace));seen.add(trace);
    const services=['sealed-services-e2e-test','sealed-authority-node','sealed-witness-node','sealed-mailbox-node'];
    assert.deepEqual(Object.keys(sha256),services.map(n=>b+n).concat(netem?[b+'sealed-blackout-acceptance-test',script]:[]));
    for(const digest of Object.values(sha256))assert.match(digest,/^[a-f\d]{64}$/);
    if(netem||profile==='native')for(const n of services.slice(1))assert.equal(hash(get(n)),sha256[b+n]);
    if(netem){
      assert.equal(sha256[script],hash(raw));
      for(const n of services)assert.equal(sha256[b+n],logs[0].sha256[b+n]);
      assert.deepEqual(verify(meta,trace+':'+nonce,get('netns_blackout.log').toString(),'build/native'),x);
    }else assert.equal(loss,undefined);
    const budget=netem?10000:750;
    assert.deepEqual(protocols.map(p=>p.protocol),['h2','h3']);
    for(const p of protocols){
      assert.equal(p.mode,netem?'netem':'loopback');assert.equal(p.budgetMs,budget);
      assert(Number.isSafeInteger(p.stalledNs)&&p.stalledNs>=(budget-1)*1e6&&p.stalledNs<(budget+Math.floor(budget/4))*1e6);
      assert(Number.isSafeInteger(p.recoveryNs)&&p.recoveryNs>0&&p.recoveryNs<=budget*1e6);
      for(const k of ['pin','initial']){assert.match(p[k],/^[a-f\d]{64}$/);assert.equal(p[k],protocols[0][k])}
      assert.equal(p.negotiated,p.pin);assert.equal(p.recovered,p.initial);
    }
    summary.push({run,commit,job:id,attempt:meta.attempt,profile,os:meta.os,artifact:a.id,digest:a.digest,report:hash(get('mailbox-'+profile+'.json')),drops:loss?.drops,protocols:protocols.map(({protocol,stalledNs,recoveryNs})=>({protocol,stalledNs,recoveryNs}))});
  }
}
assert.deepEqual(summary.map(x=>x.os+'-'+x.profile),['Linux-product','Linux-native','Linux-san','Linux-netem',...(ids.length===3?['macOS-native']:[])]);
console.log(JSON.stringify(summary,null,2));if(ids.length!==3){console.error('INCOMPLETE: missing macOS report');process.exitCode=2}
