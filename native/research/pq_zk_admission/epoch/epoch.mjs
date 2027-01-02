// RES only. One trusted local policy installation, no remote bulletin lookup.
import {createHash, randomBytes} from 'node:crypto'
import {spawnSync} from 'node:child_process'
import {DatabaseSync} from 'node:sqlite'
import {existsSync} from 'node:fs'
import {isAbsolute} from 'node:path'

const join=(...a)=>Buffer.concat(a)
const fixed=(v,n)=>Buffer.isBuffer(v)&&v.length===n
const check=ok=>{if(!ok) throw Error('invalid epoch')}
const id=x=>x.toString('hex')
const time=x=>Number.isSafeInteger(x)&&x>=0
const hash=(...a)=>createHash('shake256',{outputLength:48}).update(join(...a)).digest()
const word=x=>{const b=Buffer.alloc(8); b.writeBigUInt64LE(BigInt(x)); return b}
const tokenBytes=96+438*(2*248+24144+48) // nullifier, challenge and responses
function scope({origin,epoch,from,expiry}) {
  check(fixed(origin,32)&&time(epoch)&&epoch>0&&time(from)&&time(expiry)&&from<expiry)
  return hash(Buffer.from('sealed.res.shared.epoch.v1\0'),origin,word(epoch),word(from),word(expiry))
}
function tree(requests) {
  check(Array.isArray(requests)&&requests.length===8&&requests.every(x=>fixed(x,48)))
  const leaves=requests.map(x=>Buffer.from(x)).sort(Buffer.compare)
  check(leaves.every((x,i)=>i===0||!x.equals(leaves[i-1])))
  const levels=[leaves]
  for(let h=0;h<3;h++){
    const xs=levels[h]
    levels.push(Array.from({length:xs.length/2},(_,i)=>hash(word(3+h),xs[2*i],xs[2*i+1])))
  }
  return {levels,root:levels[3][0]}
}
export function prepare(policy){
  const secret=randomBytes(48)
  return {secret,request:hash(word(1),scope(policy),secret)}
}
function circuit(op,input){
  const exe=process.env.SEALED_EPOCH_PROOF
  check(typeof exe==='string'&&isAbsolute(exe))
  return spawnSync(exe,[op],{input,maxBuffer:tokenBytes,timeout:30000})
}
export function present(policy,secret,requests,pinnedRoot){
  check(fixed(secret,48)&&fixed(pinnedRoot,48))
  const ctx=scope(policy), {levels,root}=tree(requests)
  check(root.equals(pinnedRoot))
  const i=levels[0].findIndex(x=>x.equals(hash(word(1),ctx,secret)))
  check(i>=0)
  const nullifier=hash(word(2),ctx,secret)
  const siblings=[0,1,2].map(h=>levels[h][(i>>h)^1])
  const local=join(ctx,root,nullifier,secret,...siblings,word(i))
  try{
    const result=circuit('prove',local)
    check(result.status===0&&fixed(result.stdout,tokenBytes-48))
    return join(nullifier,result.stdout)
  }finally{local.fill(0)}
}

// One independently approved bulletin per (origin,epoch), including after
// revocation. No issuer serial or leaf identifies a spend. The database is
// authoritative and must be protected against rollback outside this harness.
export class Authority{
  #db
  constructor(path,create=false){
    check(existsSync(path)!==create)
    this.#db=new DatabaseSync(path)
    this.#db.exec('PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;')
    if(create) this.#db.exec(
      'CREATE TABLE epochs(origin TEXT, epoch INTEGER, ctx TEXT PRIMARY KEY, root TEXT NOT NULL,'+
      ' observed INTEGER NOT NULL, active INTEGER NOT NULL, UNIQUE(origin,epoch)) STRICT;'+
      'CREATE TABLE used(ctx TEXT REFERENCES epochs, serial TEXT, PRIMARY KEY(ctx,serial)) STRICT;')
  }
  pin(policy,requests){
    const ctx=scope(policy), {root}=tree(requests)
    this.#db.prepare('INSERT INTO epochs VALUES(?,?,?,?,?,1)').run(
      id(policy.origin),policy.epoch,id(ctx),id(root),policy.from)
    return root
  }
  revoke(policy){
    return this.#db.prepare('UPDATE epochs SET active=0 WHERE ctx=?').run(id(scope(policy))).changes===1
  }
  redeem(policy,token,now){
    if(!fixed(token,tokenBytes)||!time(now))return false
    const ctx=scope(policy), key=id(ctx)
    const current=()=>this.#db.prepare('SELECT * FROM epochs WHERE ctx=? AND active=1').get(key)
    const row=current()
    if(!row||now<row.observed)return false
    // A trusted time observation, even after expiry, prevents later rollback.
    if(now>=policy.expiry) {
      this.#db.prepare('UPDATE epochs SET observed=max(observed,?) WHERE ctx=?').run(now,key)
      return false
    }
    const proof=join(ctx,Buffer.from(row.root,'hex'),token)
    const serial=id(proof.subarray(96,144))
    const result=circuit('verify',proof)
    if(result.status!==0||result.stdout.length!==0)return false
    this.#db.exec('BEGIN IMMEDIATE')
    try{
      const latest=current()
      let accepted=false
      if(latest&&latest.root===row.root&&now>=latest.observed){
        this.#db.prepare('UPDATE epochs SET observed=? WHERE ctx=?').run(now,key)
        accepted=this.#db.prepare('INSERT INTO used VALUES(?,?) ON CONFLICT DO NOTHING')
          .run(key,serial).changes===1
      }
      this.#db.exec('COMMIT')
      return accepted
    }catch(e){this.#db.exec('ROLLBACK');throw e}
  }
  close(){this.#db.close()}
}
