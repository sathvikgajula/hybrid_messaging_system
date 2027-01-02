import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes,randomInt} from 'node:crypto'
import {mkdtempSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {spawn} from 'node:child_process'
import {Authority,prepare,present} from './epoch.mjs'

function spendInProcess(file,policy,token) {
  const code = `
    import {Authority} from '${new URL('./epoch.mjs',import.meta.url).href}'
    const db=new Authority(process.argv[1])
    const bytes=[]
    for await(const b of process.stdin) bytes.push(b)
    const p=JSON.parse(process.argv[2]); p.origin=Buffer.from(p.origin,'hex')
    const result=db.redeem(p,Buffer.concat(bytes),115)
    db.close()
    process.stdout.write(result?'admitted':'refused')`
  const child=spawn(process.execPath,['--input-type=module','-e',code,file,
    JSON.stringify({...policy,origin:policy.origin.toString('hex')})])
  return new Promise((resolve,reject)=>{
    let response=''
    child.stdout.on('data',chunk=>{response+=chunk})
    child.on('error',reject)
    child.stdin.on('error',reject)
    child.on('close',status=>status===0 ? resolve(response):reject(Error('child failed')))
    child.stdin.end(token)
  })
}

test('one shared root, eight private witnesses and durable nullifiers',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'epoch-'))
  const file=join(dir,'quota')
  let authority=new Authority(file,true)
  t.after(()=>{authority.close();rmSync(dir,{recursive:true,force:true})})
  const policy={origin:randomBytes(32),epoch:12,from:100,expiry:200}
  const clients=Array.from({length:8},()=>prepare(policy))
  const labels=clients.map(c=>c.request)
  assert.throws(()=>authority.pin(policy,labels.slice(1)))
  assert.throws(()=>authority.pin(policy,[labels[1],...labels.slice(1)]))
  const root=authority.pin(policy,labels)
  assert.throws(()=>authority.pin({...policy,expiry:201},labels))
  assert.throws(()=>present(policy,prepare(policy).secret,labels,root))
  assert.throws(()=>present(policy,clients[0].secret,labels,randomBytes(48)))
  const order=clients.slice()
  for(let i=7;i>0;--i){
    const j=randomInt(i+1)
    ;[order[i],order[j]]=[order[j],order[i]]
  }
  const opened=new Set()
  let matches=0,duplicates=0
  for(const c of order){
    const token=present(policy,c.secret,labels.toReversed(),root)
    const serial=token.subarray(0,48).toString('hex')
    assert(!opened.has(serial))
    // Direct disclosure test including the entire proof, not a statistical
    // test of what an arbitrary classifier could learn.
    if(labels.some(r=>token.includes(r)))matches++
    assert(!clients.some(x=>token.includes(x.secret)))
    if(opened.size===0){
      console.log('tokenBytes='+token.length)
      assert(!authority.redeem(policy,token,99))
      assert(!authority.redeem(policy,token.subarray(0,-1),110))
      assert(!authority.redeem(policy,Buffer.concat([token,Buffer.of(0)]),110))
      for(const offset of [0,48,96,344,592,token.length-1]){
        token[offset]^=1
        assert(!authority.redeem(policy,token,110))
        token[offset]^=1
      }
      const other={...policy,epoch:13}
      authority.pin(other,labels)
      assert(!authority.redeem(other,token,110))
      const valid=present(policy,c.secret,labels,root)
      assert(!valid.equals(token))
      assert(valid.subarray(0,48).equals(token.subarray(0,48)))
      assert(authority.redeem(policy,valid,110))
    }else assert(authority.redeem(policy,token,110))
    opened.add(serial)
    authority.close()
    authority=new Authority(file)
    if(!authority.redeem(policy,token,110))duplicates++
  }
  assert.equal(matches,0)
  assert.equal(duplicates,8)
  console.log('admitted=8/8 labeledLeafDisclosure=0/8 duplicateRejected=8/8')
  const another={...policy,epoch:14}
  const group=clients.map(()=>prepare(another)), requests=group.map(c=>c.request)
  const nextRoot=authority.pin(another,requests)
  const fresh=present(another,group[0].secret,requests,nextRoot)
  const race=await Promise.all([spendInProcess(file,another,fresh),spendInProcess(file,another,fresh)])
  assert.deepEqual(race.sort(),['admitted','refused'])
  assert.equal(await spendInProcess(file,another,fresh),'refused')
  const unused=present(another,group[1].secret,requests,nextRoot)
  assert(!authority.redeem(another,unused,114))
  assert(!authority.redeem(another,unused,200))
  assert(!authority.redeem(another,unused,120))
  const last={...policy,epoch:15}
  const authorized=Array.from({length:8},()=>prepare(last))
  const bulletin=authorized.map(c=>c.request)
  const final=present(last,authorized[1].secret,bulletin,authority.pin(last,bulletin))
  assert(authority.revoke(last))
  assert.equal(await spendInProcess(file,last,final),'refused')
  for(const c of authorized)c.secret.fill(0)
  assert(authority.revoke(policy))
  assert.throws(()=>authority.pin(policy,requests))
  for(const c of [...group,...clients])c.secret.fill(0)
})
