// Offline verification for the current Linux, macOS, Windows and mobile profiles.
// The collection job supplies GitHub's event and original files. Never run a
// downloaded binary, accept an expired archive or trust a worker-provided pin.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdirSync,copyFileSync,readdirSync,statSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {coordinates,producers,checkArtifact,slug} from '../../bench/2026-12-30-interop/jobs.mjs';
import {grade} from './grade.mjs';
import {origin} from './platform.mjs';
import {transferReport} from './transfer.mjs';

const hash=b=>createHash('sha256').update(b).digest('hex');
const read=f=>readFileSync(f,'utf8');
const json=f=>JSON.parse(read(f));
const write=(f,s)=>writeFileSync(f,s,{flag:'wx'});
const run=(cmd,args,opts={})=>execFileSync(cmd,args,{maxBuffer:160*1024*1024,stdio:['pipe','pipe','pipe'],...opts});
const git=(...args)=>run('git',args).toString().trim();
const fmt=x=>JSON.stringify(x,null,2)+'\n';
const [root,eventFile,checkout]=process.argv.slice(2);
const id=read(join(root,'run-id')).trim();
assert.match(id,/^[1-9][0-9]{0,17}$/);
const dir=resolve(root,id),work=join(root,'packet'),output=join(root,'public');
const data=f=>json(join(dir,f+'.json'));
let stage='run metadata';
// Keep challenges, raw logs and provider diagnostics off the public console.
try { verify(); } catch(e) {
  const frame=e.stack?.split('\n').find(l=>l.includes('offline/replay.mjs:'));
  console.error('Verification stopped at '+stage+' '+(frame?.match(/replay\.mjs:\d+/)?.[0]??''));
  process.exitCode=1;
}

function verify(){
  assert.equal(process.env.GH_TOKEN,undefined);
  assert.deepEqual(JSON.parse(run('ip',['-j','link','show'])).map(link=>link.ifname),['lo']);
  for(const family of ['-4','-6'])assert.equal(run('ip',[family,'route','show','default']).length,0);
  assert(process.geteuid()>0);
  const event=json(eventFile),runInfo=data('run'),pr=event.pull_request;
  const head=pr?pr.head.sha:checkout,branch=pr?pr.head.ref:'main',base=pr?pr.base.sha:'-';
  if(pr){
    assert.equal(event.action,'edited');
    assert.equal(pr.base.ref,'main');
    assert(runInfo.pull_requests.some(t=>t.number===pr.number&&t.head.sha===head&&t.base.sha===base));
    assert.equal(pr.head.repo.full_name,slug);
  } else {
    assert.equal(event.workflow_run.id,Number(id));
    assert.equal(event.workflow_run.head_sha,checkout);
    assert.equal(event.workflow_run.event,'push');
    assert.equal(event.workflow_run.run_attempt,runInfo.run_attempt);
  }
  const attempt=runInfo.run_attempt;
  coordinates(runInfo,{id:Number(id),attempt,head,branch,commit:checkout,base});
  assert.equal(runInfo.status,'completed');assert.equal(runInfo.conclusion,'success');
  assert.equal(git('rev-parse','HEAD'),checkout);
  const tree=git('rev-parse','HEAD^{tree}');
  const parents=git('show','-s','--format=%P','HEAD').split(' ');
  if(pr){
    assert.deepEqual(parents,[base,head]);
    assert.equal(git('rev-parse',head+'^{tree}'),tree);
  }
  const jobs=producers(runInfo,data('jobs'));
  const step=(i,s)=>assert.equal(jobs[i].steps.filter(x=>x.name===s&&x.conclusion==='success'&&x.status==='completed').length,1);
  step(0,'Prepare pinned inputs and grade network-disabled Linux build');
  step(0,'Retain separate offline evaluation evidence');
  step(0,'Independently compare two unsigned native installs and SBOMs');
  step(1,'Require P1 PTY, partition recovery and isolated token trials');
  step(1,'Build pinned static Opus for POSIX media tests');
  step(2,'Build pinned static Opus for POSIX media tests');
  step(2,'Probe NV12 Metal composition separately from the CPU test matrix');
  step(2,'Measure 30 independent synthetic capture to native poll trials');
  step(5,'Typecheck isolated iOS Wi-Fi Aware subscriber');
  step(6,'Compile isolated Android Wi-Fi Aware subscriber');
  step(3,'Build pinned static Opus for Windows media tests');
  step(5,'Run isolated ios offline mobile trial');
  step(6,'Run isolated android offline mobile trial');
  const args=[root,id,String(attempt),head,branch,checkout,base];
  const bench='native/bench/';
  stage='schedule';
  const schedule=run(process.execPath,[bench+'2026-12-30-reciprocal/schedule.mjs',...args]);
  const names=['sealed-product-transport','sealed-ubuntu-24.04-X64','sealed-macos-15-ARM64',
    'sealed-windows-2022-X64','sealed-android-arm64-apk','sealed-offline-grade'];
  const {artifacts,total_count}=data('artifacts');
  let transfer=null;
  assert.equal(total_count,names.length);
  assert.deepEqual(artifacts.map(x=>x.name).sort(),names.slice().sort());
  const archives=names.map((name,k)=>{
    stage='archive '+name;
    const a=artifacts.find(x=>x.name===name);
    checkArtifact(a,jobs[[0,1,2,3,6,0][k]]);
    const zip=join(dir,a.id+'.zip');
    assert.equal(statSync(zip).size,a.size_in_bytes);
    assert.equal('sha256:'+hash(readFileSync(zip)),a.digest);
    const files=run('unzip',['-Z1',zip]).toString().trim().split('\n');
    assert.equal(files.length,new Set(files).size);
    const get=f=>run('unzip',['-p',zip,f]);
    let count=0;
    if(k>=1&&k<=4){
      const prefix=['','linux-x64/','macos-arm64/','windows-x64/',''][k];
      const list=get(prefix+'SHA256SUMS.txt').toString().trim().split(/\r?\n/);
      const expected=list.map(line=>{
        const [,h,f]=/^([a-f0-9]{64}) [ *]([A-Za-z0-9_][A-Za-z0-9_.-]+)$/.exec(line);
        assert.equal(hash(get(prefix+f)),h);return prefix+f;
      });
      const platform=['','linux-x64','macos-arm64','windows-x64','android-arm64'][k];
      const producer=jobs[[0,1,2,3,6][k]];
      assert.equal(get(prefix+'origin.json').toString(),
        origin(checkout,tree,id,String(producer.run_attempt),platform));
      count=expected.length;
      assert.deepEqual([...expected,prefix+'SHA256SUMS.txt'].sort(),files.sort());
      if(k===1){
        const measure=jobs[1].steps.find(s=>s.name==='Measure interrupted 4 GiB transfers with the pinned Tink helper');
        assert(measure && ['success','skipped'].includes(measure.conclusion));
        if(measure.conclusion==='success'){
          const log=get(prefix+'transfer.log').toString();
          transfer=transferReport(log,checkout);
        }else{
          assert(!files.includes(prefix+'transfer.log') && !files.includes(prefix+'transfer.csv'));
        }
        const pty=get(prefix+'p1_volatile_audit.log').toString();
        for(const key of ['INTERACTIVE_SESSION','STARTUP_CONTROLS','APP_STORAGE_AUDIT','MODE_0555_STARTUP'])
          assert(pty.includes('\n'+key+': PASS\n'));
        assert.match(get(prefix+'p1-required.log').toString(),/^PRIVATE_ROOT_PTY: PASS/m);
        assert.match(get(prefix+'partition.log').toString(),/^RPC interval queue drops: [1-9]\d*$/m);
        assert.match(get(prefix+'media-netns.log').toString(),/^isolated-duplex-ok$/m);
      }
    }else if(k===5){
      assert.deepEqual(files.sort(),['inventory.json','packages.tsv','payload.sha256','receipt.json','results.xml']);
      mkdirSync(join(dir,'grade'));
      for(const f of files)write(join(dir,'grade',f),get(f));
    }else assert.deepEqual(files,['mailbox-product.json']);
    return {name,id:a.id,sha256:a.digest.slice(7),bytes:a.size_in_bytes,manifestPayloads:count};
  });
  const cases=[];
  let pin;
  for(const [i,j] of jobs.entries()){
    if(i===4||i===5)continue;
    stage='producer '+j.id;
    const raw=read(join(dir,j.id+'.log'));
    const lines=raw.split('\n').map(l=>l.replace(/^\S+\s+/,'').trimEnd());
    const once=text=>assert.equal(lines.filter(s=>s===text).length,1);
    if(i===6){
      once('offline trial: airplane mode confirmed');
      once('INSTRUMENTATION_RESULT: sealed=offline-android-ok');
      once('INSTRUMENTATION_CODE: -1');
      once('PASS offline trial with airplane mode confirmed before and after instrumentation');
      continue;
    }
    if(i===1){
      once('RO_MOUNT_PTY_SESSIONS: PASS (2)');
      once('PASS all seven independent software TPM interruption points');
      for(const stop of ['initial','created','synced','prepared','advanced','retired','final'])
        once('PASS no token secret keys after restart trial, interrupted boundary '+stop);
    }
    if(i===2){
      once('PASS keychain 3 killed writers, future and old rows refused, current rows reopened');
      once('PASS keychain fixture cleanup');
    }
    const sizes=[[75],[97,90],[89,1],[41]][i];
    const rows=lines.map(l=>l.match(/^(\d+)\/(\d+) Test\s+#\d+:\s+([\w.-]+) \.+\s*(\S+)\s+[\d.]+ sec$/)).filter(Boolean);
    assert.equal(rows.length,sizes.reduce((a,b)=>a+b,0));
    for(const n of sizes){
      const tests=rows.filter(t=>Number(t[2])===n);
      assert.equal(tests.length,n);assert(tests.every(t=>t[4]==='Passed'));
      const keys=tests.map(t=>t[3]).sort();
      assert.equal(new Set(keys).size,n);
      const must=[['volatile-terminal'],['volatile-terminal','media-software-h264'],['media-codec-only'],['media-capacity-replay']][i];
      for(const name of must)assert(keys.includes(name));
      if(i===1&&n===90)assert.deepEqual(keys,json(join(dir,'grade/inventory.json')).tests.map(t=>t.name).sort());
      cases.push({job:j.id,passed:n,names:keys});
    }
    if(i<3){
      const reports=lines.filter(l=>l.startsWith('verified-mailbox ')).map(l=>JSON.parse(l.slice(17)));
      assert.equal(reports.length,i===1?3:1);
      write(join(dir,j.id+'.reports.json'),fmt(reports));
    }
    if(i===0){
      const pins=lines.filter(l=>l.startsWith('SEALED_OFFLINE_RECEIPT '));
      assert.equal(pins.length,1);
      pin=pins[0].split(' ').slice(1);
    }
  }
  stage='outside receipt';
  assert.deepEqual(pin.slice(1,5),[checkout,tree,id,String(jobs[0].run_attempt)]);
  const archive=run('git',['archive','--format=tar',checkout]);
  assert.equal(hash(archive),pin[7]);
  const offline=grade(join(dir,'grade'),pin[0],pin.slice(1));
  assert.equal(offline.passed,90);
  stage='transport provenance';
  const reports=JSON.parse(run(process.execPath,[bench+'2026-12-30-interop/verify-run.mjs',...args]));
  stage='reproducible review archive';
  mkdirSync(work);mkdirSync(output);mkdirSync(join(work,'source'));
  run('tar',['-xf','-','-C',join(work,'source')],{input:archive});
  const receipt={repository:slug,run:id,attempt,event:runInfo.event,base,head,checkout,parents,tree,
    checks:jobs.map(j=>({name:j.name,id:j.id,attempt:j.run_attempt,status:j.conclusion})),
    archives,cases,offline,transfer,source:pin[7],reports};
  write(join(work,'evidence.json'),fmt(receipt));
  write(join(work,'schedule.csv'),schedule);
  copyFileSync('native/tools/offline/review.mjs',join(work,'verify.mjs'));
  write(join(work,'README.md'),'# Unsigned review packet\n\nAuthenticate the outer SHA-256 independently before extraction. Use Node 22.13+ on a Unix filesystem retaining executable modes to run '+String.fromCharCode(96)+'node verify.mjs'+String.fromCharCode(96)+' here. See source/AUDIT_PACKET.md for release limits. The evidence summary omits private logs, test transcripts, runner binaries and live credentials. Original protected job artifacts and logs are required for full replay. Production remains blocked.\n');
  const namesInPacket=run('find',['.','-type','f','-print0'],{cwd:work}).toString().split('\0').filter(Boolean).map(f=>f.slice(2)).sort();
  const manifest=namesInPacket.map(f=>hash(readFileSync(join(work,f)))+'  '+f+'\n').join('');
  write(join(work,'SHA256SUMS'),manifest);
  const paths=[...namesInPacket,'SHA256SUMS'].sort();
  for(const f of paths)assert.match(f,/^[a-zA-Z0-9_@.+/-]+$/);
  run('touch',['-t','202612310000.00',...paths],{cwd:work});
  const make=target=>run('zip',['-X','-q',target,'-@'],{cwd:work,input:paths.join('\n')+'\n'});
  const name='Sealed-review-'+checkout+'.zip',dest=join(output,name);
  make(dest);make(join(root,'repeat.zip'));
  const bytes=readFileSync(dest);
  assert(bytes.equals(readFileSync(join(root,'repeat.zip'))));
  const reopen=join(root,'reopen');
  run('unzip',['-q',dest,'-d',reopen]);
  stage='reopened packet consistency';
  run(process.execPath,['verify.mjs'],{cwd:reopen});
  write(join(output,'SHA256SUMS'),hash(bytes)+'  '+name+'\n');
  console.log('SEALED_REPLAY '+JSON.stringify({id,checkout,tree,source:pin[7],grade:offline.sha256,
    cases:cases.map(x=>x.passed),reports:reports.map(r=>r.report),drops:reports[3].drops,
    archives:archives.map(a=>a.sha256),zip:hash(bytes)}));
}
