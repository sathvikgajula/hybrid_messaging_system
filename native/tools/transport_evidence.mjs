// CI-only check of controlled-network-services. Trust the runner and checkout,
// never the test's choice of profile, binary hashes, protocol set or limits.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = /^[a-f0-9]{64}$/;
const services = ['sealed-services-e2e-test', 'sealed-authority-node', 'sealed-witness-node', 'sealed-mailbox-node'];
const netns = 'deploy/controlled/netns_blackout_check.sh';
const start = '=== [4/5] Running 10-daemon controlled-network-services inside air-gapped netns ===';
const end = '=== [5/5] Verifying two-namespace private veth LAN with REAL pure-PQ TLS 1.3 + D2b app exchange ===';
const pass = 'PASS: isolated Linux services and two-namespace private exchange. loopback_drops=observed veth_netem=off';

export function context(profile, dir, env, checkout) {
  assert(['product', 'native', 'san', 'netem'].includes(profile), 'unknown profile');
  const { GITHUB_REPOSITORY: repository, GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: attempt,
    GITHUB_JOB: job, GITHUB_SHA: commit, RUNNER_OS: os, RUNNER_ARCH: arch } = env;
  assert.match(repository, /^[\w.-]+\/[\w.-]+$/);
  assert.match(run, /^[1-9]\d*$/);
  assert.match(attempt, /^[1-9]\d*$/);
  assert.match(commit, /^[a-f0-9]{40}$/);
  assert.equal(commit, checkout, 'checkout differs from GitHub test SHA');
  assert.equal(job, profile === 'product' ? 'python-free-product-verify' : 'native-profile');
  assert((os === 'Linux' && arch === 'X64') || (profile === 'native' && os === 'macOS' && arch === 'ARM64'),
    'unsupported evidence runner');
  const files = services.map(name => dir + '/' + name);
  if (profile === 'netem') files.push(dir + '/sealed-blackout-acceptance-test', netns);
  const sha256 = Object.fromEntries(files.map(file => [file, hash(readFileSync(file))]));
  return { version: 1, repository, run, attempt, job, commit, os, arch, profile, sha256 };
}

// Keep the nonce in the calling shell. Only the resulting identifier goes to the fixture.
export function begin(meta, nonce = randomBytes(32).toString('hex')) {
  assert.match(nonce, hex);
  return hash(JSON.stringify({ meta, nonce })) + ':' + nonce;
}

function counter(header, stats) {
  const handle = /^qdisc\s+netem\s+([a-f0-9]+:)\s+root\s/.exec(header)?.[1];
  assert(handle && /\sloss\s+2(?:\.0+)?%(?:\s|$)/.test(header) &&
    header.split(/\sloss\s/).length === 2, 'expected 2% root netem');
  const match = /^\s*Sent \d+ bytes \d+ pkt \(dropped (\d+), overlimits \d+ requeues \d+\)\s*$/.exec(stats);
  assert(match && Number.isSafeInteger(Number(match[1])), 'invalid kernel counter');
  return { handle, dropped: Number(match[1]) };
}

function serviceLines(lines, impaired, dir) {
  if (impaired) {
    assert(!lines.some(s => /UNSUPPORTED|^FAIL:|No packet drops observed/.test(s)), 'missing loss coverage');
    return lines;
  }
  const first = lines.findIndex(s => /^ *\d+\/\d+ Test: controlled-network-services$/.test(s));
  const last = lines.findIndex(s => s.startsWith('"controlled-network-services" end time:'));
  assert(first >= 0 && last > first && lines[last - 1] === 'Test Passed.', 'missing successful CTest section');
  const command = [services[0], 'services-e2e-run', ...services.slice(1)];
  assert.equal(lines[first + 1], 'Command: ' + command.map(name => '"' + resolve(dir, name) + '"').join(' '),
    'unexpected CTest invocation');
  const outside = lines.slice(0, first).concat(lines.slice(last + 1));
  assert(!outside.some(s => / Test: controlled-network-services$|mailbox-evidence|mailbox-deadline/.test(s)),
    'multiple or misplaced service reports');
  return lines.slice(first, last);
}

export function verify(meta, token, log, dir) {
  const [trace, nonce] = token.split(':');
  assert.match(nonce, hex);
  assert.equal(token, begin(meta, nonce), 'run, build or challenge changed');
  const impaired = meta.profile === 'netem';
  const mode = impaired ? 'netem' : 'loopback';
  const budget = impaired ? 10000 : 750;
  const lines = serviceLines(log.split(/\r?\n/), impaired, dir);
  // Keep reserved events in original order, including malformed or extra rows.
  const records = lines.filter(s => /mailbox-evidence|mailbox-deadline|mailbox-rotation-ok|controlled-network-services-ok|ok (deadline fixture|paused mailbox fixture|stalled request cannot|fresh request)|qdisc |pkt \(dropped|services_loopback_drops|loopback_drops=|=== \[[45]\/5\]/.test(s));
  const take = expected => assert.equal(records.shift(), expected, 'missing or inconsistent event: ' + expected);
  let before, loss;
  if (impaired) {
    take(start);
    before = counter(records.shift(), records.shift());
  }
  const protocols = [];
  for (const protocol of ['h2', 'h3']) {
    take('mailbox-deadline mode=' + mode + ' budget_ms=' + budget + ' protocol=' + protocol);
    take('ok deadline fixture negotiated pinned transport');
    take('ok deadline fixture connected');
    take('ok paused mailbox fixture');
    const stallLine = records.shift();
    take('ok stalled request cannot reset its deadline on reconnect');
    const recoveryLine = records.shift();
    take('ok fresh request stays within one RPC budget');
    take('ok fresh request reconnects after timeout');
    const fields = records.shift()?.split(' ');
    assert.equal(fields?.length, 11, 'incomplete ' + protocol + ' evidence');
    assert.deepEqual(fields.slice(0, 5), ['mailbox-evidence-v1', trace, protocol, mode, String(budget)]);
    const [stalledNs, recoveryNs] = fields.slice(5, 7).map(s => {
      assert.match(s, /^[1-9]\d{0,10}$/);
      return Number(s);
    });
    assert(stalledNs >= (budget - 1) * 1e6 && stalledNs < (budget + Math.floor(budget / 4)) * 1e6,
      'stall outside deadline window');
    assert(recoveryNs <= budget * 1e6, 'recovery exceeded one budget');
    assert.equal(stallLine, 'mailbox-deadline stalled_ms=' + Math.floor(stalledNs / 1e6) + ' protocol=' + protocol);
    assert.equal(recoveryLine, 'mailbox-deadline recovery_ms=' + Math.floor(recoveryNs / 1e6) + ' protocol=' + protocol);
    const [pin, negotiated, initial, recovered] = fields.slice(7);
    assert.match(pin, hex);
    assert.match(initial, hex);
    assert.equal(pin, negotiated, 'negotiated pin differs');
    assert.equal(initial, recovered, 'mailbox identity changed');
    if (protocols.length) {
      assert.equal(pin, protocols[0].pin, 'different provisioned pins');
      assert.equal(initial, protocols[0].initial, 'different mailbox identities');
    }
    protocols.push({ protocol, mode, budgetMs: budget, stalledNs, recoveryNs, pin, negotiated, initial, recovered });
  }
  take('mailbox-rotation-ok protocols=2');
  take('controlled-network-services-ok');
  if (impaired) {
    const after = counter(records.shift(), records.shift());
    assert.equal(before.handle, after.handle, 'queue replaced');
    const drops = after.dropped - before.dropped;
    assert(drops > 0, 'no new drops');
    take('services_loopback_drops=' + drops);
    take(end);
    take(pass);
    loss = { percent: 2, before, after, drops };
  }
  assert.equal(records.length, 0, 'unexpected extra evidence');
  return { ...meta, nonce, trace, protocols, loss };
}

function main(action, profile, token) {
  assert(['begin', 'check'].includes(action) && ['native', 'product', 'san', 'netem'].includes(profile));
  const dir = 'build/' + (profile === 'netem' ? 'native' : profile);
  const checkout = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const meta = context(profile, dir, process.env, checkout);
  const out = 'build/ci-artifacts/' + (meta.os === 'Linux' ? 'linux-x64' : 'macos-arm64');
  const report = out + '/mailbox-' + profile + '.json';
  const log = profile === 'netem' ? out + '/netns_blackout.log' : dir + '/Testing/Temporary/LastTest.log';
  if (action === 'begin') {
    rmSync(report, { force: true });
    rmSync(log, { force: true });
    console.log(begin(meta));
    return;
  }
  assert(statSync(log).size <= 32 * 1024 * 1024, 'oversized test log');
  const verified = verify(meta, token, readFileSync(log, 'utf8'), dir);
  mkdirSync(out, { recursive: true });
  writeFileSync(report, JSON.stringify(verified, null, 2) + '\n', { flag: 'wx' });
  console.log('verified-mailbox ' + JSON.stringify(verified));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(...process.argv.slice(2));
