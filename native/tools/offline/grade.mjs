// Run this verified copy on the host. The worker never selects its own digest.
import {createHash} from 'node:crypto';
import {readFileSync, lstatSync, readdirSync, writeFileSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const reader = fileURLToPath(new URL('./ReadResults.java', import.meta.url));
const inputs = ['inventory.json','results.xml','packages.tsv'];
export const required = [
  'native-primitives','standards-kat-verification','provider-refusal','bounded-framing',
  'pure-pq-transport','controlled-network-services','controlled-directory-freshness',
  'controlled-mailbox-lifetime','vault-restarts','mailbox-restarts','platform-vaults',
  'mobile-abi','desktop-bridge-security','direct-messaging-client-e2e','shared-client-core',
  'cross-client-backlog-retry','cross-client-receipt-retry','media-quality-acceptance',
  'media-software-h264','media-capacity-replay','sbom-source-epoch','packaging-install-audit',
  'volatile-terminal','p1-audit-verdicts','research-attestation-rats','research-modules-def',
  'research-meshtastic','research-off-grid-contracts','research-ratchet-quantum',
  'research-media-sfu-relay','research-media-relay-voice','media-playout-clock',
  'research-media-sframe','research-media-pq-call','streaming-files-engine',
  'identity-recovery-freshness','release-update-manifest-verify','direct-session-e2e',
  ...['h2','h3'].flatMap(p=>['controlled-mailbox-lost-reply-', 'cross-client-lost-reply-retry-',
    'cross-client-lost-reply-cancel-'].map(n=>n+p))
];
function load(path) {
  const s = lstatSync(path);
  assert(s.isFile() && s.nlink === 1 && s.size > 0 && s.size <= 32*1024*1024, 'invalid evidence file');
  return readFileSync(path);
}
function coordinates(ctx) {
  assert.equal(ctx.length,7);
  const [commit,tree,run,attempt,toolchain,image,source] = ctx;
  for(const v of [commit,tree]) assert.match(v,/^[a-f0-9]{40}$/);
  for(const v of [toolchain,image,source]) assert.match(v,/^[a-f0-9]{64}$/);
  for(const v of [run,attempt]) assert.match(v,/^[1-9][0-9]{0,19}$/);
  return {version:1,profile:'offline-linux-release',commit,tree,run,attempt,toolchain,image,source};
}
function manifest(dir, ctx) {
  assert(lstatSync(dir).isDirectory());
  return Buffer.from(JSON.stringify({...coordinates(ctx),
    grader:hash(readFileSync(fileURLToPath(import.meta.url))),reader:hash(readFileSync(reader)),
    files:Object.fromEntries(inputs.map(f=>[f,hash(load(join(dir,f)))]))})+'\n');
}
export function seal(dir, ctx) {
  assert.deepEqual(readdirSync(dir).sort(), [...inputs].sort());
  const bytes=manifest(dir,ctx);
  writeFileSync(join(dir,'receipt.json'),bytes,{flag:'wx',mode:0o600});
  return hash(bytes);
}
export function grade(dir, expected, ctx) {
  assert.match(expected,/^[a-f0-9]{64}$/);
  const verify=()=>{
    assert.deepEqual(readdirSync(dir).sort(),[...inputs,'receipt.json'].sort());
    const bytes=load(join(dir,'receipt.json'));
    assert.equal(hash(bytes), expected,'external receipt mismatch');
    assert(bytes.equals(manifest(dir,ctx)), 'coordinates or file digest mismatch');
  };
  verify();
  const inv = JSON.parse(load(join(dir,'inventory.json')));
  assert.equal(inv.kind,'ctestInfo');
  assert.equal(inv.version.major,1);
  const names=inv.tests.map(t=>t.name).sort();
  assert.equal(new Set(names).size,names.length);
  for(const n of required) assert(names.includes(n),'missing '+n);
  const actual=execFileSync('java',[reader,resolve(dir,'results.xml')],{
    encoding:'utf8',timeout:30000,maxBuffer:128*1024,stdio:['ignore','pipe','pipe']
  }).trim().split('\n');
  assert.deepEqual(actual,names);
  verify();
  return {passed:names.length,sha256:expected};
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) {
  const [mode,dir,...args]=process.argv.slice(2);
  assert(['seal','grade'].includes(mode));
  if(mode==='seal')console.log(seal(dir,args));
  else console.log(JSON.stringify(grade(dir,args.shift(),args)));
}
