// Offline RES experiment, one pinned route per private SQLite database.
// Assumes trusted local storage and an independently supplied DTN clock.
// The database contains opaque wires and visible routing/retry metadata.
// Never use a P1/P2 terminal, live account, vault, or session key here.
import { DatabaseSync } from 'node:sqlite'
import { maxWire, validateRoute, verifyBundle } from './bpv7.mjs'

const maxBundles = 64
const maxBytes = 512 * 1024
const maxAttempts = 4

export class CarryQueue {
  #db
  #route

  constructor(file, route) {
    validateRoute(route)
    this.#route = {source: route.source, destination: route.destination, key: Buffer.from(route.key)}
    this.#db = new DatabaseSync(file)
    try {
      this.#db.exec(`
        PRAGMA trusted_schema=OFF;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS route (
          id INTEGER PRIMARY KEY CHECK(id=1), source INTEGER NOT NULL,
          destination INTEGER NOT NULL, last_ms INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS pending (
          created INTEGER NOT NULL, seq INTEGER NOT NULL, expires INTEGER NOT NULL,
          attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND ${maxAttempts}),
          next_ms INTEGER NOT NULL, wire BLOB NOT NULL CHECK(length(wire) BETWEEN 1 AND ${maxWire}),
          PRIMARY KEY (created, seq)
        ) STRICT;`)
      this.#db.prepare('INSERT OR IGNORE INTO route VALUES(1, ?, ?, 0)').run(route.source, route.destination)
      const pinned = this.#db.prepare('SELECT * FROM route WHERE id=1').get()
      if (pinned.source !== route.source || pinned.destination !== route.destination)
        throw new Error('route mismatch')
    } catch (e) {
      this.close()
      throw e
    }
  }

  close() {
    this.#route.key.fill(0)
    this.#db.close()
  }

  #transaction(now, run) {
    if (!Number.isSafeInteger(now) || now <= 0 || now > 2 ** 48 - 1) throw new Error('clock unavailable')
    const db = this.#db
    db.exec('BEGIN IMMEDIATE')
    try {
      const updated = db.prepare('UPDATE route SET last_ms=? WHERE id=1 AND last_ms<=?').run(now, now)
      if (updated.changes !== 1) throw new Error('clock regression')
      db.prepare('DELETE FROM pending WHERE expires<=?').run(now)
      const result = run(db)
      db.exec('COMMIT')
      return result
    } catch (e) {
      db.exec('ROLLBACK')
      throw e
    }
  }

  store(input, now) {
    if (!Buffer.isBuffer(input) || input.length > maxWire) throw new Error('invalid wire')
    const wire = Buffer.from(input)
    const {created, sequence, expires} = verifyBundle(this.#route, wire)
    return this.#transaction(now, db => {
      if (now < created || now >= expires) return 'outside-lifetime'
      const old = db.prepare('SELECT wire FROM pending WHERE created=? AND seq=?').get(created, sequence)
      if (old) return wire.equals(old.wire) ? 'duplicate' : 'conflict'
      const {n, used} = db.prepare('SELECT count(*) AS n, total(length(wire)) AS used FROM pending').get()
      if (n >= maxBundles || used + wire.length > maxBytes) return 'full'
      db.prepare('INSERT INTO pending VALUES(?, ?, ?, 0, ?, ?)').run(created, sequence, expires, now, wire)
      return 'stored'
    })
  }

  // Only call at a contact opportunity. Reverify from storage, then charge
  // the attempt durably before releasing an exact copy to the next hop.
  // Neither handoff nor retry exhaustion proves delivery. Retain through
  // expiry so a duplicate cannot reset the retry count.
  claim(now, availableBytes=maxWire) {
    if (!Number.isSafeInteger(availableBytes) || availableBytes<0)
      throw new Error('invalid contact budget')
    return this.#transaction(now, db => {
      const row = db.prepare(`SELECT * FROM pending WHERE next_ms<=? AND attempts<? AND length(wire)<=?
        ORDER BY next_ms, expires, created, seq LIMIT 1`).get(now, maxAttempts, availableBytes)
      if (!row) return null
      const wire = Buffer.from(row.wire)
      const {created, sequence, expires} = verifyBundle(this.#route, wire)
      if (row.created !== created || row.seq !== sequence || row.expires !== expires ||
          created > now || now >= expires) throw new Error('inconsistent stored envelope')
      const retry = now + 1000 * 2 ** row.attempts
      db.prepare(`UPDATE pending SET attempts=attempts+1, next_ms=?
        WHERE created=? AND seq=?`).run(retry, created, sequence)
      return wire
    })
  }
}
