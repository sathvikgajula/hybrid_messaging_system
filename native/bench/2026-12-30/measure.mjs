// Each sample includes a fresh process and four complete MLS lifecycles.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const expected = [];
for (const creator of [true, false]) {
  for (const first of [true, false]) {
    expected.push('PASS suite=0x0021 openmls_creator=' + creator +
      ' openmls_commit_first=' + first + ' final_epoch=5');
  }
}
console.log('trial,elapsed_ms,passed_lifecycles');
for (let i = 1; i <= 20; i++) {
  const start = performance.now();
  const lines = execFileSync(process.argv[2], [], {encoding: 'utf8', timeout: 120000});
  const elapsed = performance.now() - start;
  assert.deepEqual(lines.trimEnd().split(/\r?\n/), expected);
  console.log([i, elapsed.toFixed(3), expected.length].join(','));
}
