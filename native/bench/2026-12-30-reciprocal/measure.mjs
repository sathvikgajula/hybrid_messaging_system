// Twenty independent supervisor lifetimes. Each includes a fresh group,
// both implementations, enrollment, storage, interruptions and assertions.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {resolve} from 'node:path';
import {performance} from 'node:perf_hooks';

const [exe, adapter] = process.argv.slice(2).map(p => resolve(p));
assert(exe && adapter);
const rows = ['trial,elapsed_ms'];
for (let i = 1; i <= 20; i++) {
  const start = performance.now();
  const r = spawnSync(exe, ['--reciprocal', adapter], {
    timeout: 120000, encoding: 'utf8', maxBuffer: 1048576
  });
  const ms = performance.now() - start;
  if (r.error) throw r.error;
  assert.equal(r.status, 0, 'reciprocal lifecycle failed');
  assert.equal(r.stdout.trimEnd(),
    'PASS reciprocal suite=0x0021 both_stores=true pending_restored=true retired_epoch=5');
  // Same-parent sibling and duplicate Commit, replayed and expired app.
  assert.equal(r.stderr.trimEnd(), ['process commit','process commit',
    'unprotect app message','unprotect app message']
    .map(s => 'sealed-mls-abi error: ' + s).join('\n'));
  rows.push([i,ms.toFixed(3)].join(','));
}
console.log(rows.join('\n'));
