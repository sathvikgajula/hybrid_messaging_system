import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {mkdtempSync, rmSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {Quota} from '../quota.mjs'
import {commitment, issue, mix, prepare, present, redeem} from './batch.mjs'

const policy = {origin: randomBytes(32), epoch: 3, from: 100, expiry: 200}
const key = randomBytes(48)
const clients = Array.from({length: 8}, () => prepare(policy))
const requests = clients.map(c => c.request)
const batch = mix(requests)

function authority(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sealed-merkle-'))
  const db = join(dir, 'quota')
  const q = new Quota(db, true)
  t.after(() => { q.close(); rmSync(dir, {recursive: true, force: true}) })
  return {db, q, ...issue(q, key, policy, batch)}
}

test('only order is hidden from the issuer, and collusion links each redemption', t => {
  const {bulletin} = authority(t)
  for (let i = 0; i < 8; ++i) {
    for (let j = i+1; j < 8; ++j) {
      const permuted = requests.slice()
      ;[permuted[i], permuted[j]] = [permuted[j], permuted[i]]
      assert.deepEqual(mix(permuted), batch)
    }
    const token = present(policy, clients[i].opening, bulletin)
    // Negative control. A holder of the original labeled submissions
    // immediately recovers the client from its disclosed opening.
    const revealed = commitment(policy, token.subarray(1, 97))
    assert.equal(requests.findIndex(c => c.equals(revealed)), i)
    assert.deepEqual(batch.subarray(token[0]*48, (token[0]+1)*48), revealed)
    assert.equal(bulletin.includes(clients[i].opening), false)
  }
})

test('bounded canonical batch, membership, authentication and audience binding', t => {
  const {q, bulletin} = authority(t)
  assert.throws(() => mix(requests.slice(1)))
  assert.throws(() => mix([requests[1], ...requests.slice(1)]))
  assert.throws(() => mix([Buffer.alloc(47), ...requests.slice(1)]))
  const unsorted = Buffer.concat([batch.subarray(48,96), batch.subarray(0,48), batch.subarray(96)])
  assert.throws(() => issue(q, key, policy, unsorted))
  assert.throws(() => issue(q, key, policy, batch))
  assert.throws(() => present(policy, prepare(policy).opening, bulletin))
  const token = present(policy, clients[0].opening, bulletin)
  assert.equal(token.length, 289)
  for (let i = 0; i < token.length; ++i) {
    assert(!redeem(q, key, policy, token.subarray(0, i), 110))
    const bad = Buffer.from(token)
    bad[i] ^= 1
    assert(!redeem(q, key, policy, bad, 110))
  }
  assert(!redeem(q, key, policy, Buffer.concat([token, Buffer.of(0)]), 110))
  assert(!redeem(q, randomBytes(48), policy, token, 110))
  for (const change of [{epoch: 4}, {origin: randomBytes(32)}, {expiry: 300}, {from: 99}])
    assert(!redeem(q, key, {...policy, ...change}, token, 110))
  assert(redeem(q, key, policy, token, 110))
})

test('one grant per leaf, durable double-spend prevention and revocation', t => {
  const {db, q, grant, bulletin} = authority(t)
  const tokens = clients.map(c => present(policy, c.opening, bulletin))
  assert(!redeem(q, key, policy, tokens[0], 99))
  for (const token of tokens.slice(0, 6)) assert(redeem(q, key, policy, token, 100))
  const other = new Quota(db)
  try {
    for (const token of tokens.slice(0, 6)) assert(!redeem(other, key, policy, token, 101))
    assert(redeem(other, key, policy, tokens[6], 102))
    assert(!redeem(q, key, policy, tokens[6], 103))
    assert(q.revoke(grant))
    assert(!redeem(other, key, policy, tokens[7], 104))
  } finally { other.close() }
})

test('exclusive expiry remains closed on clock regression', t => {
  const {q, bulletin} = authority(t)
  const token = present(policy, clients[4].opening, bulletin)
  assert(!redeem(q, key, policy, token, 200))
  assert(!redeem(q, key, policy, token, 199))
})
