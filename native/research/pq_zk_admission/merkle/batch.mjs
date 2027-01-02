// RES, offline, one authority. The Merkle path identifies a leaf. The
// submitting mixer must not disclose who supplied it. No blind signature,
// anonymity proof, or permissionless activation follows from this experiment.
import {createHash, createHmac, randomBytes, timingSafeEqual} from 'node:crypto'

const depth = 3, width = 1 << depth, size = 48
const prefix = Buffer.from('sealed.res.merkle.v1\0')
const join = (...parts) => Buffer.concat(parts)
const digest = (domain, ...parts) => createHash('sha384')
  .update(join(prefix, Buffer.of(domain), ...parts)).digest()
const derive = (domain, length, ...parts) => createHash('shake256', {outputLength: length})
  .update(join(prefix, Buffer.of(domain), ...parts)).digest()
const id = (domain, b) => derive(domain, 32, b).toString('hex')
const fixed = (b, n) => Buffer.isBuffer(b) && b.length === n
function check(ok) {
  if (!ok) throw Error('invalid Merkle batch')
}

// The origin and epoch are fixed by local policy, never a token's choice.
function context({origin, epoch, from, expiry}) {
  check(fixed(origin, 32) && Number.isInteger(epoch) && epoch > 0 && epoch <= 0xffffffff &&
        Number.isSafeInteger(from) && from >= 0 && Number.isSafeInteger(expiry) && expiry > from)
  const b = Buffer.alloc(52)
  origin.copy(b)
  b.writeUInt32BE(epoch, 32)
  b.writeBigUInt64BE(BigInt(from), 36)
  b.writeBigUInt64BE(BigInt(expiry), 44)
  return b
}

export function commitment(policy, opening) {
  check(fixed(opening, 2 * size))
  return derive(1, size, context(policy), opening)
}

export function prepare(policy) {
  const opening = randomBytes(2 * size) // independent serial and salt
  return {opening, request: commitment(policy, opening)}
}

// Admission to a slot requires independent external authorization. The mixer
// strips arrival order. Only these fixed-size requests reach the batch issuer.
export function mix(requests) {
  check(Array.isArray(requests) && requests.length === width)
  const sorted = Array.from(requests, b => {
    check(fixed(b, size))
    return Buffer.from(b)
  }).sort(Buffer.compare)
  for (let i = 1; i < width; ++i) check(!sorted[i].equals(sorted[i-1]))
  return Buffer.concat(sorted)
}

function tree(batch) {
  check(fixed(batch, width * size))
  const leaves = Array.from({length: width}, (_, i) => batch.subarray(i * size, (i+1) * size))
  check(mix(leaves).equals(batch))
  const levels = [leaves.map(leaf => digest(2, leaf))]
  for (let i = 0; i < depth; ++i) {
    const prior = levels[i]
    levels.push(Array.from({length: prior.length / 2}, (_, j) =>
      digest(3, prior[j*2], prior[j*2+1])))
  }
  return {leaves, levels, root: levels[depth][0]}
}

function authenticate(key, ctx, root) {
  check(fixed(key, size))
  return createHmac('sha384', key).update(join(prefix, Buffer.of(4), ctx, root)).digest()
}

// Shared-key, privately verifiable batch. Holders of the key can also issue.
// The existing single-writer quota database is authoritative for revocation,
// monotone clock checks and atomic consumption across process restarts.
export function issue(quota, key, policy, batch) {
  const ctx = context(policy)
  const {leaves, root} = tree(batch)
  const tag = authenticate(key, ctx, root)
  const grant = id(5, join(ctx, root))
  quota.enroll(grant, policy.epoch, policy.from, policy.expiry, leaves.map(b => id(6, b)))
  return {grant, bulletin: join(batch, tag)}
}

// Clients construct a path from the same bulletin, with no per-leaf query.
// Fixed representation: one index byte, opening, three siblings, root tag.
export function present(policy, opening, bulletin) {
  check(fixed(bulletin, (width+1) * size))
  const {leaves, levels} = tree(bulletin.subarray(0, width * size))
  const request = commitment(policy, opening)
  const index = leaves.findIndex(leaf => leaf.equals(request))
  check(index >= 0)
  const siblings = Array.from({length: depth}, (_, i) => levels[i][(index >> i) ^ 1])
  return join(Buffer.of(index), opening, ...siblings, bulletin.subarray(width * size))
}

export function redeem(quota, key, policy, token, now) {
  if (!fixed(token, 1 + (depth+3) * size) || token[0] >= width) return false
  const ctx = context(policy)
  const request = commitment(policy, token.subarray(1, 1 + 2 * size))
  let root = digest(2, request)
  let off = 1 + 2 * size
  for (let i = 0; i < depth; ++i) {
    const sibling = token.subarray(off, off + size)
    root = (token[0] >> i) & 1 ? digest(3, sibling, root) : digest(3, root, sibling)
    off += size
  }
  if (!timingSafeEqual(token.subarray(off), authenticate(key, ctx, root))) return false
  return quota.spend(id(5, join(ctx, root)), policy.epoch, id(6, request), now)
}
