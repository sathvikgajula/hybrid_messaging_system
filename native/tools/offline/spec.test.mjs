import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,statSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
const read=f=>readFileSync('.oss-scanner/'+f,'utf8');
test('offline-only specification, routing disabled',()=>{
  // Intentionally limited YAML subset. No anchors, duplicate keys, implicit defaults or reports.
  assert.equal(read('project.yaml').split('\n').filter(x=>!x.startsWith('#')).join('\n'),
    ['repo: https://github.com/sathvikgajula/hybrid_messaging_system',
     'primary_contact: disabled@example.invalid','disabled: true','dockerfile: .oss-scanner/Dockerfile',
     ...['threat_model','report_guidelines','patch_guidelines'].map(k=>k+': .oss-scanner/'+k+'.md'),
     'output_format:','  email:','    min_severity: none','  github_security_advisory:',
     '    min_severity: none',''].join('\n'));
  for(const k of ['threat_model','report_guidelines','patch_guidelines'])
    assert(statSync('.oss-scanner/'+k+'.md').size>200);
});
test('Linux CI requires a protected interactive PTY and scopes its allowance',()=>{
  const wrapper='native/tools/offline/linux_ctest.sh';
  const ci=readFileSync('.github/workflows/test.yml','utf8');
  assert.equal(ci.match(/-DSEALED_REQUIRE_P1_SESSION:BOOL=ON/g)?.length,3);
  assert(read('Dockerfile').includes('-DSEALED_REQUIRE_P1_SESSION:BOOL=ON'));
  for(const dir of ['product','native','san'])
    assert.equal(ci.split('bash '+wrapper+' build/'+dir+'\n').length,2);
  assert(ci.includes('bash '+wrapper+' p1-audit | tee '));
  assert.match(readFileSync(wrapper,'utf8'),/p1_volatile_audit\.sh .* --require-session\)/);
  execFileSync('bash',['-n',wrapper]);
  assert.throws(()=>execFileSync('bash',[wrapper,'build/native'],{env:{PATH:process.env.PATH}}),
    e=>e.status===64);
  assert.throws(()=>execFileSync('bash',[wrapper,'build/san','-R','other'],
    {env:{PATH:process.env.PATH,GITHUB_ACTIONS:'true',RUNNER_OS:'Linux'}}),e=>e.status===64);
});
test('separate preparation, unprivileged runtime and network-disabled compilation',()=>{
  const spec=read('Dockerfile');
  assert.match(spec,/COPY \. \/src\nWORKDIR \/src/);
  assert.match(spec,/USER 10001:10001\nRUN --network=none cmake /);
  assert(!/^RUN (?!\-\-network=none )/m.test(spec));
  assert(!/\b(?:curl|wget|apt-get|ssh|npm)\b/.test(spec));
  assert.match(read('run.sh'),/scratch=\$\(mktemp -d \/work\/ctest\.X+\)/);
  assert.match(read('run.sh'),/TMPDIR="\$scratch" ctest .*--output-on-failure/);
  assert.match(readFileSync('native/tools/offline/qualify.sh','utf8'),/--tmpfs \/tmp:rw,nosuid,nodev,noexec,/);
  assert.match(read('Toolchain'),/^FROM ubuntu@sha256:[a-f0-9]{64}$/m);
  for(const path of ['.oss-scanner/run.sh','native/tools/offline/qualify.sh'])
    execFileSync('bash',['-n',path]);
});
