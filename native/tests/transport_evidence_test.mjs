import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { begin, context, verify } from '../tools/transport_evidence.mjs';

const dir = mkdtempSync(join(tmpdir(), 'sealed-evidence-'));
test.after(() => rmSync(dir, { recursive: true, force: true }));
const names = ['sealed-services-e2e-test', 'sealed-authority-node', 'sealed-witness-node',
  'sealed-mailbox-node', 'sealed-blackout-acceptance-test'];
for (const name of names) writeFileSync(join(dir, name), name);
const env = {
  GITHUB_REPOSITORY: 'fixture/test', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '1',
  GITHUB_JOB: 'native-profile', GITHUB_SHA: 'a'.repeat(40), RUNNER_OS: 'Linux', RUNNER_ARCH: 'X64',
};
const pin = '1'.repeat(64), id = '2'.repeat(64), other = '3'.repeat(64);

function example(profile, { stalled, recovery, mac = false } = {}) {
  const runner = { ...env };
  if (mac) Object.assign(runner, { RUNNER_OS: 'macOS', RUNNER_ARCH: 'ARM64' });
  if (profile === 'product') runner.GITHUB_JOB = 'python-free-product-verify';
  const meta = context(profile, dir, runner, runner.GITHUB_SHA);
  const token = begin(meta);
  const mode = profile === 'netem' ? 'netem' : 'loopback';
  const budget = mode === 'netem' ? 10000 : 750;
  stalled ??= budget * 1e6;
  recovery ??= 12345678;
  const lines = [];
  const queue = count => lines.push(
    'qdisc netem 8001: root refcnt 2 limit 1000 delay 25ms  10ms loss 2% reorder 5% 50% gap 1',
    ` Sent 196669 bytes 375 pkt (dropped ${count}, overlimits 0 requeues 0) `);
  if (mode === 'netem') {
    lines.push('=== [4/5] Running 10-daemon controlled-network-services inside air-gapped netns ===');
    queue(7);
  } else {
    lines.push('20/80 Test: controlled-network-services', 'Command: ' +
      [names[0], 'services-e2e-run', ...names.slice(1, 4)].map(s => '"' + join(dir, s) + '"').join(' '));
  }
  for (const protocol of ['h2', 'h3']) {
    lines.push(
      `mailbox-deadline mode=${mode} budget_ms=${budget} protocol=${protocol}`,
      'ok deadline fixture negotiated pinned transport',
      'ok deadline fixture connected',
      'ok paused mailbox fixture',
      `mailbox-deadline stalled_ms=${Math.floor(stalled / 1e6)} protocol=${protocol}`,
      'ok stalled request cannot reset its deadline on reconnect',
      `mailbox-deadline recovery_ms=${Math.floor(recovery / 1e6)} protocol=${protocol}`,
      'ok fresh request stays within one RPC budget',
      'ok fresh request reconnects after timeout',
      `mailbox-evidence-v1 ${token.split(':')[0]} ${protocol} ${mode} ${budget} ${stalled} ${recovery} ${pin} ${pin} ${id} ${id}`);
  }
  lines.push('mailbox-rotation-ok protocols=2', 'controlled-network-services-ok');
  if (mode === 'netem') {
    queue(70);
    lines.push('services_loopback_drops=63',
      '=== [5/5] Verifying two-namespace private veth LAN with REAL pure-PQ TLS 1.3 + D2b app exchange ===',
      'PASS: isolated Linux services and two-namespace private exchange. loopback_drops=observed veth_netem=off');
  } else lines.push('Test Passed.', '"controlled-network-services" end time: Dec 29 00:14 EST');
  const log = lines.join('\n');
  const check = (input = log, current = meta, challenge = token) => verify(current, challenge, input, dir);
  const reject = (pattern, replacement) => {
    const modified = log.replace(pattern, replacement);
    assert.notEqual(modified, log, 'mutation must affect evidence');
    assert.throws(() => check(modified), undefined, String(pattern));
  };
  return { meta, token, log, check, reject };
}

test('accept the five configured profiles and bind one result to each protocol', () => {
  for (const fixture of [example('product'), example('san'), example('native'), example('native', { mac: true }), example('netem')]) {
    const report = fixture.check();
    assert.deepEqual(report.protocols.map(r => r.protocol), ['h2', 'h3']);
    assert.equal(report.loss?.drops, fixture.meta.profile === 'netem' ? 63 : undefined);
    assert.equal(report.trace, fixture.token.split(':')[0]);
    assert.equal(Object.keys(report.sha256).length, report.loss ? 6 : 4);
  }
});

test('reject stale runs, mixed context, binary drift and mismatched checkout', () => {
  const { check, meta, token, log } = example('native');
  assert.throws(() => check(log, meta, begin(meta)), /mailbox-evidence|deep-equal/);
  assert.throws(() => check(log, meta, token + ':extra'));
  for (const field of ['repository', 'run', 'attempt', 'job', 'commit', 'os', 'arch', 'profile']) {
    assert.throws(() => check(log, { ...meta, [field]: 'different' }), /challenge changed/);
  }
  assert.throws(() => context('native', dir, env, 'b'.repeat(40)), /checkout/);
  assert.throws(() => context('native', dir, { ...env, GITHUB_RUN_ID: '' }, env.GITHUB_SHA));
  const binary = join(dir, names[1]);
  writeFileSync(binary, 'rebuilt');
  try {
    assert.throws(() => check(log, context('native', dir, env, env.GITHUB_SHA)), /challenge changed/);
  } finally {
    writeFileSync(binary, names[1]);
  }
});

test('reject missing, duplicated, mixed or malformed protocol evidence in either mode', () => {
  for (const profile of ['native', 'netem']) {
    const { reject, token } = example(profile);
    reject(/^mailbox-evidence-v1 .* h3 .*$/m, '');
    reject(/^mailbox-evidence-v1 .*$/m, '$&\n$&');
    reject(/h3/g, 'h2');
    reject(' h3 ', ' h1 ');
    reject(token.split(':')[0], other);
    reject('mailbox-evidence-v1', 'mailbox-evidence-v2');
    reject('budget_ms=', 'budget_ms=1');
    reject('recovery_ms=12', 'recovery_ms=13');
    reject('12345678', '1e7');
    reject(pin, other);
    reject(id, other);
    reject(pin + ' ' + pin, other + ' ' + other);
    reject(id + ' ' + id, other + ' ' + other);
    reject('ok deadline fixture negotiated pinned transport', '');
    reject('mailbox-rotation-ok protocols=2', 'mailbox-rotation-ok protocols=1');
    reject('controlled-network-services-ok', '');
    reject('controlled-network-services-ok', '$&\nmailbox-evidence-extra');
  }
});

test('enforce nanosecond bounds independently of rounded log times', () => {
  for (const [profile, low, high, limit] of [['native', 749e6, 937e6, 750e6], ['netem', 9999e6, 12500e6, 10000e6]]) {
    example(profile, { stalled: low, recovery: limit }).check();
    example(profile, { stalled: high - 1 }).check();
    assert.throws(example(profile, { stalled: low - 1 }).check, /stall outside/);
    assert.throws(example(profile, { stalled: high }).check, /stall outside/);
    assert.throws(example(profile, { recovery: limit + 1 }).check, /recovery exceeded/);
  }
});

test('require exactly one successful CTest invocation of the selected binaries', () => {
  const { log, check, reject } = example('native');
  reject('Test Passed.', 'Test Failed.');
  reject('sealed-witness-node', 'other-node');
  reject(/^Command:.+$/m, '$& --netem');
  assert.throws(() => check(log + '\n' + log));
});

test('reject incomplete or contradictory kernel and namespace evidence', () => {
  const { reject } = example('netem');
  reject('loss 2%', 'loss 0%');
  reject('8001:', '8002:');
  reject('dropped 7,', 'dropped 70,');
  reject('dropped 70,', 'dropped 6,');
  reject('dropped 70,', 'dropped 99999999999999999999,');
  reject('services_loopback_drops=63', 'services_loopback_drops=62');
  reject('services_loopback_drops=63', '$&\n$&');
  reject('loopback_drops=observed', 'loopback_drops=unsupported');
  reject('veth_netem=off', 'veth_netem=on');
  reject('=== [4/5]', 'UNSUPPORTED\n=== [4/5]');
  reject('=== [5/5]', '');
});
