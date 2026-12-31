// Offline only. The caller supplies expected run coordinates independently.
// A new result is never inferred from a copied successful job on a partial rerun.
import assert from 'node:assert/strict';

export const slug = 'sathvikgajula/hybrid_messaging_system';
const repository = 1020608901;
const workflow = 'Hybrid Messaging CI';
const common = 'Configure pinned library, build, and run all native tests (zero Python)';
const upload = 'Upload platform build artifacts';
const checks = new Map([
  ['python-free-product-verify', ['ubuntu-24.04',
    'Build and test native product with python/python3 blocked on PATH',
    'Test transport evidence acceptance and rejection', 'Upload product transport evidence']],
  ['native-profile (ubuntu-24.04)', ['ubuntu-24.04', common, upload,
    'Verify full native build with ASan/UBSan and 4x50k libFuzzer (Linux)',
    'Run Linux ip-netns zero-egress blackout & P1 volatile terminal audits (Ubuntu 24.04)']],
  ['native-profile (macos-15)', ['macos-15', common, upload,
    'Build & test React 19 UI + hardened Tauri 2 host (macOS 15)']],
  ['native-profile (windows-2022)', ['windows-2022', common, upload]],
  ['formal-verification-proverif', ['ubuntu-24.04',
    'Run Sealed V3 D2b ProVerif 2.05 symbolic verification suite']],
  ['ios-mobile-build', ['macos-15',
    'Build & execute SwiftPM SealedMobile + SealedApp + SealedMobileSmoke (with D2b)',
    'Compile SealedMobile library for iOS Simulator SDK (Xcode arm64-apple-ios16.0-simulator)']],
  ['android-apk-build', ['ubuntu-24.04',
    'Generate SQLCipher amalgamation and build real Android arm64-v8a APK',
    'Upload Android arm64-v8a APK artifact']]
]);

export function coordinates(run, {id, attempt, head, branch, base, commit}) {
  assert(Number.isSafeInteger(id) && id > 0);
  assert(Number.isSafeInteger(attempt) && attempt > 0);
  for (const sha of [head,commit]) assert.match(sha,/^[a-f0-9]{40}$/);
  if (base === '-') {
    assert.equal(commit,head);
    assert.equal(branch,'main');
  } else {
    assert.match(base,/^[a-f0-9]{40}$/);
    assert(branch && branch !== 'main');
  }
  for (const actual of [run.repository,run.head_repository]) {
    assert.equal(actual.id,repository);
    assert.equal(actual.full_name,slug);
  }
  assert.equal(run.id,id);
  assert.equal(run.run_attempt,attempt);
  assert.equal(run.head_sha,head);
  assert.equal(run.head_branch,branch);
  assert.equal(run.name,workflow);
  assert.equal(run.workflow_id,212129842);
  assert.equal(run.path,'.github/workflows/test.yml');
  assert.equal(run.event,base === '-' ? 'push' : 'pull_request');
}

function positive(n) {
  assert(Number.isSafeInteger(n) && n > 0);
}

export function producers(run, {jobs,total_count}) {
  const latest = run.run_attempt;
  positive(latest);
  assert.equal(jobs.length,total_count,'missing pages');
  assert.equal(jobs.length,latest*checks.size,'incomplete attempt history');
  assert.equal(new Set(jobs.map(j=>j.id)).size,jobs.length,'duplicate job ID');
  const seen = new Set();
  for(const j of jobs) {
    positive(j.id);
    positive(j.run_attempt);
    assert(j.run_attempt<=latest && checks.has(j.name));
    assert.equal(j.run_id,run.id);
    assert.equal(j.workflow_name,workflow);
    assert.equal(j.head_sha,run.head_sha);
    assert.equal(j.head_branch,run.head_branch);
    assert.deepEqual(j.labels,[checks.get(j.name)[0]]);
    seen.add(j.run_attempt+'/'+j.name);
  }
  assert.equal(seen.size,jobs.length,'duplicate context');
  return [...checks].map(([name,[, ...steps]])=>{
    const current = jobs.find(j=>j.name===name && j.run_attempt===latest);
    assert.equal(current.status,'completed',name);
    assert.equal(current.conclusion,'success',name);
    positive(current.runner_id);
    for (const step of steps) {
      const found=current.steps.filter(s=>s.name===step);
      assert.equal(found.length,1,step);
      assert.equal(found[0].status,'completed',step);
      assert.equal(found[0].conclusion,'success',step);
    }
    const original=jobs.filter(j=>j.name===name && j.conclusion==='success' &&
      j.status==='completed' && j.runner_id===current.runner_id &&
      j.started_at===current.started_at && j.completed_at===current.completed_at &&
      Date.parse(j.created_at)<=Date.parse(j.started_at) &&
      Date.parse(j.started_at)<Date.parse(j.completed_at));
    assert.equal(original.length,1,'ambiguous or missing producer for '+name);
    assert.deepEqual(original[0].steps,current.steps);
    return original[0];
  });
}

export function checkArtifact(a, j) {
  positive(a.id);
  assert.equal(a.expired,false);
  const w=a.workflow_run;
  assert.equal(w.repository_id,repository);
  assert.equal(w.head_repository_id,repository);
  assert.equal(w.id,j.run_id);
  assert.equal(w.head_sha,j.head_sha);
  assert.equal(w.head_branch,j.head_branch);
  assert(Date.parse(a.created_at)>=Date.parse(j.started_at));
  assert(Date.parse(a.created_at)<=Date.parse(j.completed_at));
}
