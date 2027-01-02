import test from 'node:test'
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { crcX25, encodeBundle, maxLifetime, payloadIPPT, verifyBundle } from './bpv7.mjs'
import { CarryQueue } from './carry.mjs'

const hex = s => Buffer.from(s, 'hex')
const route = {source: 42, destination: 71230, key: randomBytes(48)}
const now = 850000000000

// Opaque SLD2M-shaped synthetic bytes. No D2b authentication asserted.
function record(size = 120) {
  const data = randomBytes(size)
  hex('534c44324d01030100').copy(data)
  data[41] = 0
  data.writeUInt32BE(size - 70, 66)
  return data
}
const fields = {created: now, sequence: 25, lifetime: 20000, payload: record()}
const bundle = (overrides = {}) => encodeBundle(route, {...fields, ...overrides})

test('RFC 9173 Appendix A.4 figure 24 and CRC-16/X-25 check value', () => {
  const primary = hex('88070000820282010282028202018202820201820018281a000f4240')
  const payload = hex('526561647920746f2067656e657261746520612033322d62797465207061796c6f6164')
  const ippt = payloadIPPT(primary, payload, 3)
  assert.equal(ippt.toString('hex'), '07' + primary.toString('hex') + '0101000b03005823' + payload.toString('hex'))
  // The example uses a short key. Never accept it in the actual queue (§3.5).
  const key = hex('1a2b'.repeat(8))
  assert.equal(createHmac('sha384', key).update(ippt).digest('hex'),
    'f75fe4c37f76f046165855bd5ff72fbfd4e3a64b4695c40e2b787da005ae819f0a2e30a2e8b325527de8aefb52e73d71')
  assert.throws(() => encodeBundle({...route, key}, fields))
  assert.equal(crcX25(Buffer.from('123456789')), 0x906e)
})

test('canonical profile rejects every truncated prefix, byte mutation and suffix', () => {
  const wire = bundle()
  assert.deepEqual(verifyBundle(route, wire), {
    created: now, sequence: 25, expires: now + fields.lifetime, payload: fields.payload
  })
  for (let i = 0; i < wire.length; ++i) {
    assert.throws(() => verifyBundle(route, wire.subarray(0, i)), /invalid BPv7/)
    const changed = Buffer.from(wire)
    changed[i] ^= 1
    assert.throws(() => verifyBundle(route, changed), /invalid BPv7/)
  }
  assert.throws(() => verifyBundle(route, Buffer.concat([wire, hex('ff')])))
  assert.throws(() => verifyBundle({...route, destination: 13}, wire))
  assert.throws(() => verifyBundle({...route, key: randomBytes(48)}, wire))
  for (const update of [{created: 0}, {sequence: -1}, {lifetime: maxLifetime+1},
                        {lifetime: 0}, {payload: Buffer.alloc(100)}, {payload: record(64001)}])
    assert.throws(() => bundle(update))
})

function path(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sealed-bpv7-'))
  t.after(() => rmSync(dir, {recursive:true, force:true}))
  return join(dir, 'carry.sqlite')
}

test('two interrupted contacts survive restart with immutable wires and bounded retries', t => {
  const file = path(t)
  let first = new CarryQueue(file, route)
  const original = bundle()
  const input = Buffer.from(original)
  assert.equal(first.store(input, now), 'stored')
  input.fill(0)
  assert.equal(first.store(original, now), 'duplicate')
  assert.equal(first.store(bundle({payload: record()}), now), 'conflict')
  assert.deepEqual(first.claim(now), original) // loss
  first.close()
  assert.throws(() => new CarryQueue(file, {...route, source:99}), /route mismatch/)
  first = new CarryQueue(file, route)
  const next = new CarryQueue(':memory:', route)
  try {
    assert.throws(() => first.claim(now-1), /clock regression/)
    assert.equal(first.claim(now+999), null)
    const hop = first.claim(now+1000)
    assert.deepEqual(hop, original)
    assert.equal(next.store(hop, now+1300), 'stored')
    assert.deepEqual(next.claim(now+8100), original)
    assert.deepEqual(first.claim(now+3000), original)
    assert.deepEqual(first.claim(now+7000), original)
    assert.equal(first.store(original, now+15000), 'duplicate')
    assert.equal(first.claim(now+15000), null)
    assert.equal(next.claim(now+20000), null)
    assert.equal(next.store(original, now+20000), 'outside-lifetime')
  } finally { first.close(); next.close() }
})

test('tampering in local storage stops release after restart', t => {
  const file = path(t)
  const queue = new CarryQueue(file, route)
  queue.store(bundle(), now)
  queue.close()
  const db = new DatabaseSync(file)
  db.exec('UPDATE pending SET expires=expires+1')
  db.close()
  const restarted = new CarryQueue(file, route)
  try { assert.throws(() => restarted.claim(now), /inconsistent/) }
  finally { restarted.close() }
})

test('byte quota, record quota, expiry and clock checks', () => {
  for (const [size, limit] of [[120,64], [64000,8]]) {
    const q = new CarryQueue(':memory:', route)
    try {
      assert.equal(q.store(bundle(), now-1), 'outside-lifetime')
      for (let seq = 0; seq < limit; ++seq)
        assert.equal(q.store(bundle({sequence:seq, payload:record(size)}), now), 'stored')
      assert.equal(q.store(bundle({sequence:limit, payload:record(size)}), now), 'full')
      const later = now + fields.lifetime
      assert.equal(q.store(bundle({created:later}), later), 'stored')
      assert.deepEqual(q.claim(later), bundle({created:later}))
      assert.throws(() => q.claim(0), /unavailable/)
    } finally { q.close() }
  }
})

test('a small contact skips the large head without debiting its retries', t => {
  const dir=mkdtempSync(join(tmpdir(),'short-contact-'))
  t.after(()=>rmSync(dir,{recursive:true,force:true}))
  const db=join(dir,'carry.db')
  const large=bundle({sequence:1,payload:record(700)})
  const small=bundle({sequence:2})
  const q=new CarryQueue(db,route)
  try {
    assert.equal(q.store(large,now),'stored')
    assert.equal(q.store(small,now),'stored')
    assert.throws(()=>q.claim(now,-1))
    for (let i=0;i<10;++i) assert.equal(q.claim(now,small.length-1),null)
    assert.deepEqual(q.claim(now,small.length),small)
  } finally { q.close() }
  const reopened=new CarryQueue(db,route)
  try {
    assert.deepEqual(reopened.claim(now,large.length),large)
    assert.equal(reopened.claim(now,large.length),null)
  } finally { reopened.close() }
})
