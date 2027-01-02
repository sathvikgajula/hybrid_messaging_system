import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { encodeBundle, verifyBundle } from './bpv7.mjs'
import { CarryQueue } from './carry.mjs'

const temp = mkdtempSync(join(tmpdir(), 'bpv7-roundtrip-'))
const peer = spawn(process.argv[2], [], {stdio: ['pipe', 'pipe', 'inherit']})
const exited = once(peer, 'exit')
try {
  let data = Buffer.alloc(0), counter = 0
  for await (const block of peer.stdout) {
    data = Buffer.concat([data, block])
    assert(data.length < 65000)
    const end = data.indexOf(10)
    if (end < 0 || data.length - end - 1 < Number(data.subarray(0, end))) continue
    const payload = data.subarray(end + 1)
    const reverse = counter === 1
    const route = {source: reverse ? 42 : 19, destination: reverse ? 19 : 42, key: randomBytes(48)}
    const wire = encodeBundle(route, {created: 850000000000, sequence: counter, lifetime: 30000, payload})
    const file = join(temp, counter + '.sqlite')
    const first = new CarryQueue(file, route)
    try { assert.equal(first.store(wire, 850000000001), 'stored') }
    finally { first.close() }
    const resumed = new CarryQueue(file, route)
    try {
      const later = resumed.claim(850000020000)
      assert.deepEqual(later, wire)
      peer.stdin.write(verifyBundle(route, later).payload)
    } finally { resumed.close() }
    ++counter
    data = Buffer.alloc(0)
  }
  assert.deepEqual(await exited, [0, null])
  assert.equal(counter, 3)
  console.log('Three D2b messages authenticated after BPv7 store and restart')
} finally {
  peer.kill()
  rmSync(temp, {recursive:true, force:true})
}
