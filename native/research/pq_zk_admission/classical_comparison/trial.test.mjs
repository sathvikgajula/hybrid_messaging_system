// Offline classical comparison only. No networking, production adapter or
// fallback. A private verifier shares an ephemeral issuer key in this fixture.
import {privateVerif as v, Token, TOKEN_TYPES} from '@cloudflare/privacypass-ts';
import {DatabaseSync} from 'node:sqlite';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {Quota} from '../quota.mjs';

const digest = data => createHash('sha256').update(data).digest();
const service = 'issuer.invalid';
const asId = () => randomBytes(32).toString('hex');
const relay = new v.Origin(['relay.invalid']);

// The issuer consumes an authorized credit before responding. A failure can
// lose a credit. Retrying an uncertain issue cannot mint another credential.
async function issue(issuer, credits, scope, serial, bytes) {
  if (bytes.length !== 52) return null;
  const request = v.TokenRequest.deserialize(bytes);
  if (!Buffer.from(bytes).equals(request.serialize())) return null;
  if (!credits.spend(scope, 1, serial, 15)) return null;
  return (await issuer.issue(request)).serialize();
}

// Redemption never receives the issuer credit or blinded request.
// One disposable authoritative database per challenge. No database fallback.
function open(file, challenge, provision = false) {
  const db = new DatabaseSync(file);
  const context = digest(challenge.serialize());
  db.exec('PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000');
  if (provision) {
    db.exec('CREATE TABLE scope (id INTEGER PRIMARY KEY CHECK(id=1), digest BLOB NOT NULL, clock INTEGER NOT NULL, active INTEGER NOT NULL) STRICT; CREATE TABLE redeemed(nonce BLOB PRIMARY KEY NOT NULL) STRICT;');
    db.prepare('INSERT INTO scope VALUES (1,?,10,1)').run(context);
  }
  function commit(now, nonce) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const p = db.prepare('SELECT * FROM scope WHERE id=1').get();
      assert(context.equals(p.digest));
      let accepted = false;
      if (p.active && now >= p.clock) {
        db.prepare('UPDATE scope SET clock=?,active=? WHERE id=1').run(now, now >= 20 ? 0 : 1);
        if (now < 20) accepted = db.prepare('INSERT INTO redeemed VALUES (?) ON CONFLICT(nonce) DO NOTHING').run(nonce).changes === 1;
      }
      db.exec('COMMIT');
      return accepted;
    } catch(e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }
  return {
    close(){ db.close(); },
    async redeem(issuer, bytes, now) {
      if (!Number.isSafeInteger(now) || now < 0 || bytes.length !== 146) return false;
      const token = Token.deserialize(TOKEN_TYPES.VOPRF, bytes);
      const input = token.authInput;
      if (!Buffer.from(bytes).equals(token.serialize()) || !context.equals(input.challengeDigest) ||
          !Buffer.from(input.tokenKeyId).equals(await issuer.tokenKeyID()) ||
          !await issuer.verify(token)) return false;
      return commit(now, input.nonce);
    }
  };
}

test('RFC 9578 private verification, separate issuance and durable spend',async t=>{
  const root=mkdtempSync(join(tmpdir(),'sealed-compare-'));
  const key=await v.keyGen();
  const issuer=new v.Issuer(service,key.privateKey,key.publicKey);
  const challenge=relay.createTokenChallenge(service,randomBytes(32));
  const credits=new Quota(join(root,'issue'),true);
  const file=join(root,'redeem');
  let ledger=open(file,challenge,true);
  t.after(()=>{
    key.privateKey.fill(0);
    ledger.close();
    credits.close();
    rmSync(root,{recursive:true,force:true});
  });
  const scope=asId(), serials=Array.from({length:8},asId);
  credits.enroll(scope,1,10,20,serials);
  const wires=[], start=performance.now();
  for (const serial of serials) {
    const client=new v.Client();
    const request=(await client.createTokenRequest(challenge,key.publicKey)).serialize();
    const reply=await issue(issuer,credits,scope,serial,request);
    assert.equal(reply.length,145);
    assert.equal(await issue(issuer,credits,scope,serial,request),null);
    const token=await client.finalize(client.deserializeTokenResponse(reply));
    wires.push(token.serialize());
  }
  const issued=performance.now();
  assert.equal(new Set(wires.map(x=>digest(x).toString('hex'))).size,8);
  const other=open(join(root,'other'),relay.createTokenChallenge(service,randomBytes(32)),true);
  try { assert.equal(await other.redeem(issuer,wires[0],15),false); } finally { other.close(); }
  const bad=Uint8Array.from(wires[0]);
  bad[bad.length-1]^=1;
  assert.equal(await ledger.redeem(issuer,bad,15),false);
  assert.equal(await ledger.redeem(issuer,wires[0].subarray(1),15),false);
  const results=await Promise.all(Array.from({length:8},()=>ledger.redeem(issuer,wires[0],15)));
  assert.equal(results.filter(Boolean).length,1);
  ledger.close();
  ledger=open(file,challenge);
  assert.equal(await ledger.redeem(issuer,wires[0],15),false);
  const before=performance.now();
  for(const wire of wires.slice(1,7)) assert.equal(await ledger.redeem(issuer,wire,16),true);
  const elapsed=performance.now()-before;
  assert.equal(await ledger.redeem(issuer,wires[7],20),false);
  assert.equal(await ledger.redeem(issuer,wires[7],18),false);
  console.log('classical VOPRF fixture',JSON.stringify({request:52,response:145,credential:146,
    issueAndFinalize8Ms:+(issued-start).toFixed(2),verifyAndRecord6Ms:+elapsed.toFixed(2)}));
});
