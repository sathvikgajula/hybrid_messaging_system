// Generalization of ../2026-12-30/recheck.mjs for protected main pushes
// and PRs. The historical verifier and all frozen evidence stay unchanged.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {begin,verify} from '../../tools/transport_evidence.mjs';
import {checkArtifact,coordinates,producers,slug} from './jobs.mjs';

// Keep original trace challenges and identities out of diagnostics.
try {
  verifyRun();
} catch (err) {
  const line = err.stack?.split('\n').find(x => x.includes('/2026-12-30-interop/'));
  const at = line?.match(/(jobs|verify-run)\.mjs:\d+/)?.[0] ?? 'input';
  console.error('INCOMPLETE or mismatched CI evidence at '+at);
  process.exitCode = 1;
}

function verifyRun() {
  const [root,run,attempt,head,branch,commit,base]=process.argv.slice(2);
  assert.equal(process.argv.length,9,'expected DIR RUN ATTEMPT HEAD BRANCH CHECKOUT BASE_OR_DASH');
  for(const n of [run,attempt]) assert.match(n,/^[1-9]\d*$/);
  const dir=resolve(root);
  const read=f=>JSON.parse(readFileSync(resolve(dir,run,f),'utf8'));
  const metadata=read('run.json');
  coordinates(metadata,{id:Number(run),attempt:Number(attempt),head,branch,commit,base});
  const built=producers(metadata,read('jobs.json'));
  assert.equal(metadata.status,'completed');
  assert.equal(metadata.conclusion,'success');
  const git=(...args)=>execFileSync('git',['--git-dir='+dir+'/integration.git',...args]);
  assert.equal(git('rev-parse','--verify',commit+'^{commit}').toString().trim(),commit);
  if(base!=='-') assert.equal(git('show','-s','--format=%P',commit).toString().trim(),base+' '+head);
  assert(git('show',commit+':native/tools/transport_evidence.mjs').equals(
    readFileSync(new URL('../../tools/transport_evidence.mjs',import.meta.url))));
  const hash=b=>createHash('sha256').update(b).digest('hex');
  const script='deploy/controlled/netns_blackout_check.sh';
  const raw=git('show',commit+':'+script);
  const {artifacts,total_count}=read('artifacts.json');
  assert.equal(artifacts.length,total_count);
  assert.equal(new Set(artifacts.map(a=>a.id)).size,artifacts.length);
  process.chdir(resolve(dir,run));
  const seen=new Set(),summary=[];
  for(const j of built.slice(0,3)){
    const id=String(j.id);
    const prod=j.name==='python-free-product-verify',mac=j.name==='native-profile (macos-15)';
    assert(prod||mac||j.name==='native-profile (ubuntu-24.04)');
    assert.deepEqual(j.labels,[mac?'macos-15':'ubuntu-24.04']);
    const name=prod?'sealed-product-transport':mac?'sealed-macos-15-ARM64':'sealed-ubuntu-24.04-X64';
    const as=artifacts.filter(x=>x.name===name);assert.equal(as.length,1);const a=as[0];
    checkArtifact(a,j);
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
      assert.deepEqual(meta,{version:1,repository:slug,run,attempt:String(j.run_attempt),job:prod?j.name:'native-profile',commit,os:mac?'macOS':'Linux',arch:mac?'ARM64':'X64',profile,sha256});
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
  assert.deepEqual(summary.map(x=>x.os+'-'+x.profile),
    ['Linux-product','Linux-native','Linux-san','Linux-netem','macOS-native']);
  console.log(JSON.stringify(summary,null,2));
}
