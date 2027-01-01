// Run this verified copy on the host. The worker never selects its own digest.
import {createHash} from 'node:crypto';
import {readFileSync, lstatSync, readdirSync, writeFileSync} from 'node:fs';
import {join, resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const reader = fileURLToPath(new URL('./ReadResults.java', import.meta.url));
const inputs = ['inventory.json','results.xml','packages.tsv','payload.sha256'];
// Pin all 90 Linux Release cases independently of the worker's inventory.
export const required = Object.freeze([
  'blackout-independence-acceptance',
  'bounded-framing',
  'cli-passphrase-smoke',
  'codec-fuzz-regression',
  'controlled-directory-freshness',
  'controlled-directory-offline',
  'controlled-e2e-mailbox-rpc',
  'controlled-mailbox-lifetime',
  'controlled-mailbox-lost-reply-h2',
  'controlled-mailbox-lost-reply-h3',
  'controlled-mailbox-startup',
  'controlled-network',
  'controlled-network-services',
  'controlled-network-soak-smoke',
  'cross-client-backlog-retry',
  'cross-client-lost-reply-cancel-h2',
  'cross-client-lost-reply-cancel-h3',
  'cross-client-lost-reply-retry-h2',
  'cross-client-lost-reply-retry-h3',
  'cross-client-offline-retry',
  'cross-client-receipt-retry',
  'cross-client-staged-retry',
  'crypto-agility-migration',
  'desktop-bridge-security',
  'direct-messaging-client-e2e',
  'direct-session-e2e',
  'identity-recovery-freshness',
  'inbox-poll-bounds',
  'mailbox-harness',
  'mailbox-restarts',
  'media-capacity-replay',
  'media-playout-clock',
  'media-quality-acceptance',
  'media-software-h264',
  'mobile-abi',
  'native-primitives',
  'native-profile-wire',
  'netns-loss-reporting',
  'optional-argon',
  'optional-siv',
  'p1-audit-verdicts',
  'packaging-install-audit',
  'platform-vaults',
  'preview-lan-contacts',
  'preview-lan-udp',
  'provider-inventory',
  'provider-refusal',
  'pure-pq-transport',
  'release-update-manifest-verify',
  'research-anamorphic-duress',
  'research-attestation-rats',
  'research-committee-blackbox',
  'research-committee-encrypted-transport',
  'research-committee-handoff',
  'research-committee-multiprocess',
  'research-device-credential',
  'research-gate-d-cost-model',
  'research-general-access-lsss',
  'research-guardian-algebra',
  'research-malicious-cts',
  'research-media-pq-call',
  'research-media-relay-verifier',
  'research-media-relay-voice',
  'research-media-sframe',
  'research-media-sfu-relay',
  'research-meshtastic',
  'research-modules-def',
  'research-mvba-recovery',
  'research-off-grid-contracts',
  'research-pq-recovery-compare',
  'research-predictor-bench',
  'research-privacy-routing-overhead',
  'research-ratchet-quantum',
  'research-verifiable-pir',
  'research-witness-assumptions',
  'research-workspace-mpc',
  'research-workspace-p1',
  'sbom-generator-verify',
  'sbom-media-profiles',
  'sbom-source-epoch',
  'shared-client-core',
  'single-use-capabilities',
  'soak-workspace-safety',
  'standards-kat-verification',
  'streaming-files-engine',
  'transport-accept-exec',
  'transport-socket-exec',
  'transport-wan-fault-emulation',
  'vault-restarts',
  'volatile-terminal'
]);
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
  const payload=load(join(dir,'payload.sha256')).toString().trimEnd().split('\n');
  const files=payload.map(row=>/^([0-9a-f]{64})  ((?:lib)?sealed-[a-zA-Z0-9_.-]+)$/.exec(row)?.[2]);
  assert(files.length && files.every(Boolean) && new Set(files).size===files.length);
  for(const name of ['sealed-cli','sealed-provider-check','sealed-media-quality-test','libsealed-crypto.a'])
    assert(files.includes(name),'missing offline payload '+name);
  const inv = JSON.parse(load(join(dir,'inventory.json')));
  assert.equal(inv.kind,'ctestInfo');
  assert.equal(inv.version.major,1);
  const names=inv.tests.map(t=>t.name).sort();
  assert.equal(new Set(names).size,names.length);
  assert.deepEqual(names,[...required], 'unexpected Linux test inventory');
  const actual=execFileSync('java',[reader,resolve(dir,'results.xml')],{
    encoding:'utf8',timeout:30000,maxBuffer:128*1024,stdio:['ignore','pipe','pipe']
  }).trim().split('\n');
  assert.deepEqual(actual,names);
  verify();
  return {passed:names.length,sha256:expected,payloadSha256:hash(load(join(dir,'payload.sha256'))),payloadFiles:files.length};
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) {
  const [mode,dir,...args]=process.argv.slice(2);
  assert(['seal','grade'].includes(mode));
  if(mode==='seal')console.log(seal(dir,args));
  else console.log(JSON.stringify(grade(dir,args.shift(),args)));
}
