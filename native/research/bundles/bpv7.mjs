// RES only. Fixed BPv7 profile for synthetic, already encrypted SLD2M records.
// BIB protects integrity only. Every BIB verifier with this symmetric key can
// mint a bundle. The recipient must independently authenticate D2b before use.
import { createHmac, timingSafeEqual } from 'node:crypto'

function requireValid(ok) {
  if (!ok) throw new Error('invalid BPv7 envelope')
}

const bytes = (...octets) => Buffer.from(octets)
const join = (...parts) => Buffer.concat(parts)
const u32 = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff
const maxTime = 2 ** 48 - 1
export const maxLifetime = 7 * 86400000
export const maxWire = 65535

// RFC 8949 preferred serialization, unsigned integers and definite bstr only.
function head(value, type = 0) {
  requireValid(Number.isSafeInteger(value) && value >= 0)
  if (value < 24) return bytes(type + value)
  const width = value <= 255 ? 1 : value <= 65535 ? 2 : u32(value) ? 4 : 8
  const b = Buffer.alloc(1 + width)
  b[0] = type + 24 + Math.log2(width)
  if (width === 8) b.writeBigUInt64BE(BigInt(value), 1)
  else b.writeUIntBE(value, 1, width)
  return b
}

const bstr = b => join(head(b.length, 0x40), b)
const ipn = (node, service) => join(bytes(0x82, 2, 0x82), head(node), head(service))
const payloadHeader = bytes(1, 1, 0)
const bibHeader = number => join(bytes(11), head(number), bytes(0))

// RFC 9171 §§4.2.1, 4.3.1. Primary block is covered by the payload
// integrity scope but is not itself a BIB target, so it needs its own CRC.
export function crcX25(data) {
  let crc = 0xffff
  for (const octet of data) {
    crc ^= octet
    for (let i = 0; i < 8; ++i) crc = (crc >>> 1) ^ ((crc & 1) ? 0x8408 : 0)
  }
  return crc ^ 0xffff
}

// RFC 9173 §3.7. This is a CBOR sequence, without array framing.
export function payloadIPPT(primary, payload, number = 2) {
  return join(bytes(7), primary, payloadHeader, bibHeader(number), bstr(payload))
}

export function validateRoute({source, destination, key}) {
  requireValid(u32(source) && u32(destination) && source && destination &&
    source < 0xffffffff && destination < 0xffffffff && source !== destination &&
    Buffer.isBuffer(key) && key.length === 48)
}

// This outer check cannot verify the underlying AEAD. The exact D2b
// receiver remains authoritative for version, replay and epoch processing.
function checkRecord(wire) {
  requireValid(Buffer.isBuffer(wire) && wire.length >= 86 && wire.length <= 64000 &&
    wire.subarray(0, 8).equals(Buffer.from('534c44324d010301', 'hex')))
  const flags = wire[8]
  requireValid(flags === 0 || flags === 1 || flags === 3)
  const sizeAt = 66 + (flags ? 1088 + 1184 : 0) + (flags === 3 ? 48 : 0)
  requireValid(sizeAt + 20 <= wire.length && wire.readUInt32BE(sizeAt) === wire.length - sizeAt - 4)
}

// All timestamps are milliseconds since the DTN epoch, 2000-01-01 UTC.
// The origin must supply a unique (source, created, sequence) tuple.
export function encodeBundle(route, {created, sequence, lifetime, payload}) {
  validateRoute(route)
  checkRecord(payload)
  requireValid(Number.isSafeInteger(created) && created > 0 && created <= maxTime &&
    u32(sequence) && u32(lifetime) && lifetime > 0 && lifetime <= maxLifetime)

  const source = ipn(route.source, 0)
  const primary = join(bytes(0x89, 7, 4, 1), ipn(route.destination, 1), source,
    source, bytes(0x82), head(created), head(sequence), head(lifetime), bytes(0x42, 0, 0))
  primary.writeUInt16BE(crcX25(primary), primary.length - 2)

  const tag = createHmac('sha384', route.key).update(payloadIPPT(primary, payload)).digest()
  // RFC 9172 §3.6, RFC 9173 §§3.3–3.4. Target 1, context 1, parameters
  // present, pinned source, SHA variant 6, full scope 7, one result.
  const asb = join(bytes(0x81, 1, 1, 1), source,
    bytes(0x82, 0x82, 1, 6, 0x82, 3, 7, 0x81, 0x81, 0x82, 1), bstr(tag))
  return join(bytes(0x9f), primary, bytes(0x85), bibHeader(2), bytes(0), bstr(asb),
    bytes(0x85), payloadHeader, bytes(0), bstr(payload), bytes(0xff))
}

// Parse only the fixed shape and bounded lengths. Rebuild the complete
// deterministic encoding with the pinned endpoints and policy, then compare
// the entire wire (including CRC, ASB, HMAC, framing and terminator).
export function verifyBundle(route, wire) {
  validateRoute(route)
  requireValid(Buffer.isBuffer(wire) && wire.length <= maxWire)
  let i = 0
  function take(n) {
    requireValid(n <= wire.length - i)
    i += n
    return wire.subarray(i - n, i)
  }
  function read(type = 0) {
    const value = take(1)[0] - type
    requireValid(value >= 0 && value <= 27)
    if (value < 24) return value
    const b = take(2 ** (value - 24))
    const n = b.length === 8 ? Number(b.readBigUInt64BE()) : b.readUIntBE(0, b.length)
    requireValid(Number.isSafeInteger(n))
    return n
  }
  take(5 + ipn(route.destination, 1).length + 2 * ipn(route.source, 0).length + 1)
  const created = read(), sequence = read(), lifetime = read()
  take(3 + 5) // CRC and BIB header
  take(read(0x40))
  take(5) // payload header
  const payload = take(read(0x40))
  const expected = encodeBundle(route, {created, sequence, lifetime, payload})
  requireValid(wire.length === expected.length && timingSafeEqual(wire, expected))
  return {created, sequence, expires: created + lifetime, payload: Buffer.from(payload)}
}
