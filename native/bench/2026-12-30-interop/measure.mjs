// Each sample includes all child processes, setup, assertions and cleanup.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {resolve} from 'node:path';

const [exe, adapter] = process.argv.slice(2).map(p => resolve(p));
assert(exe && adapter);
const modes = [
  ['isolated', ['--isolated'], [true, false].map(first =>
    'PASS isolated suite=0x0021 openmls_commit_first=' + first + ' final_epoch=8 members=3')],
  ['adapter', ['--adapter', adapter], [
    'PASS adapter suite=0x0021 verified_binding=true before_rename=1 after_sync=2 final_epoch=5']]
];
const rows = ['trial,mode,elapsed_ms,schedules'];
for (let n = 1; n <= 20; n++) {
  for (const [mode, args, expected] of modes) {
    const start = performance.now();
    const {status, stdout, stderr, error} = spawnSync(exe, args, {encoding:'utf8',timeout:120000});
    const elapsed = performance.now() - start;
    if (error) throw error;
    assert.equal(status, 0, mode + ' failed');
    assert.deepEqual(stdout.trimEnd().split(/\r?\n/), expected);
    // Intentional duplicate commit, consumed application and expired epoch.
    const refused = ['process commit','unprotect app message','unprotect app message']
      .map(s => 'sealed-mls-abi error: ' + s).join('\n');
    assert.equal(stderr.trimEnd(), mode === 'adapter' ? refused : '');
    rows.push([n, mode, elapsed.toFixed(3), expected.length].join(','));
  }
}
console.log(rows.join('\n'));
