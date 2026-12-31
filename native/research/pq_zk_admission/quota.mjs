// Isolated local accounting experiment. Never accepts bytes from a socket.
// The fixture's externally authorized ticket set stands in for an issuer.
// A single authoritative writer is required. No offline credit at replicas.
import {existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';

const id = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const time = n => Number.isSafeInteger(n) && n >= 0;
export class Quota {
  #db;
  constructor(file, provision = false) {
    if (!provision && !existsSync(file)) throw Error('authority unavailable');
    this.#db = new DatabaseSync(file);
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;');
    if (provision) this.#db.exec(`
      CREATE TABLE policy (scope TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
        expiry INTEGER NOT NULL, observed INTEGER NOT NULL, active INTEGER NOT NULL) STRICT;
      CREATE TABLE ticket (scope TEXT REFERENCES policy, serial TEXT UNIQUE NOT NULL,
        spent INTEGER NOT NULL DEFAULT 0 CHECK(spent IN (0,1))) STRICT;`);
  }
  #commit(op) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const result = op();
      this.#db.exec('COMMIT');
      return result;
    } catch (e) {
      this.#db.exec('ROLLBACK');
      throw e;
    }
  }
  enroll(scope, epoch, from, expiry, serials) {
    if (!id(scope) || !time(epoch) || !time(from) || !time(expiry) || expiry <= from ||
        !Array.isArray(serials) || serials.length < 1 || serials.length > 4096 ||
        !serials.every(id)) throw Error('invalid grant');
    this.#commit(()=>{
      this.#db.prepare('INSERT INTO policy VALUES(?,?,?,?,1)').run(scope,epoch,expiry,from);
      const add = this.#db.prepare('INSERT INTO ticket(scope,serial) VALUES(?,?)');
      for(const serial of serials) add.run(scope,serial);
    });
  }
  revoke(scope) {
    if (!id(scope)) throw Error('invalid grant');
    return this.#commit(()=>this.#db.prepare('UPDATE policy SET active=0 WHERE scope=?').run(scope).changes===1);
  }
  spend(scope,epoch,serial,now) {
    if (!id(scope) || !id(serial) || !time(epoch) || !time(now)) return false;
    return this.#commit(()=>{
      const p=this.#db.prepare('SELECT * FROM policy WHERE scope=?').get(scope);
      if (!p || !p.active || p.epoch!==epoch || now<p.observed) return false;
      this.#db.prepare('UPDATE policy SET observed=? WHERE scope=?').run(now,scope);
      if (now>=p.expiry) return false;
      return this.#db.prepare('UPDATE ticket SET spent=1 WHERE scope=? AND serial=? AND spent=0')
        .run(scope,serial).changes===1;
    });
  }
  close(){ this.#db.close(); }
}
