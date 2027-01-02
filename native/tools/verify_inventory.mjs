// Offline consistency check for the two Syft exports and native build inputs.
// An independently authenticated tree and a trusted build remain prerequisites.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {dirname} from 'node:path/posix';

export const manifests = [
  'native/apps/desktop-tauri/Cargo.lock',
  'native/apps/react-ui/package-lock.json',
  'native/research/formal/rust-wire/Cargo.lock',
  'native/research/openmls/Cargo.lock',
  'native/research/openmls/interop/Cargo.lock',
  'native/research/pq_zk_admission/Cargo.lock',
  'native/research/pq_zk_admission/classical_comparison/package-lock.json',
  'native/mobile/android/app/build.gradle.kts',
  'native/mobile/ios/Package.swift'
];
const nativeInputs = [
  '.github/workflows/test.yml','native/CMakeLists.txt',
  'native/research/openmls/Cargo.lock','native/research/pq_zk_admission/Cargo.lock',
  'native/research/tink_helper/CMakeLists.txt'
];
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function verifyInventory(sourceBytes, installed, inventory) {
  const native = inventory('native.cdx.json');
  const cdx = inventory('dependencies.cdx.json');
  const spdx = inventory('dependencies.spdx.json');
  const hashes = new Map(installed);
  assert(hashes.size > 1);
  assert.equal(hashes.size, installed.length, 'duplicate installed file');
  const expected = new Map(manifests.map(name => [name,sha256(sourceBytes(name))]));
  for (const [name,digest] of hashes) {
    assert.match(digest,/^[a-f0-9]{64}$/);
    if (name === 'native.cdx.json') continue; // Checked separately, never nested in the scanner.
    expected.set('installed/'+name,digest);
  }
  const prefix='sealed:manifest_sha256:';
  const props=native.metadata.properties.filter(p => p.name.startsWith(prefix));
  assert.equal(props.length,nativeInputs.length);
  for(const path of nativeInputs) {
    assert.deepEqual(props.filter(p => p.name === prefix+path).map(p => p.value),
      [sha256(sourceBytes(path))], 'native input '+path);
  }
  assert(spdx.packages.length && cdx.components.length && native.components.length);
  const folders=new Set(['.']);
  for (const name of expected.keys()) {
    for (let d=dirname(name); d!=='.'; d=dirname(d)) folders.add(d);
  }
  const files=new Map(expected);
  for(const entry of spdx.files) {
    const name=entry.fileName;
    // Syft represents directories with OTHER and a placeholder SHA-1.
    if(folders.delete(name)) {
      assert.deepEqual(entry.fileTypes,['OTHER']);
      continue;
    }
    assert(files.has(name),'extra or duplicate SPDX entry '+name);
    assert.deepEqual(entry.checksums.filter(h=>h.algorithm==='SHA256').map(h=>h.checksumValue),
      [files.get(name)],'SPDX digest '+name);
    files.delete(name);
  }
  assert.equal(files.size,0,'missing SPDX entries');
  for(const entry of cdx.components.filter(p => p.type==='file')) {
    assert(entry.name.startsWith('/'));
    const name=entry.name.slice(1);
    assert(expected.has(name),'extra or duplicate CycloneDX entry '+name);
    assert.deepEqual(entry.hashes.filter(h=>h.alg==='SHA-256').map(h=>h.content),
      [expected.get(name)],'CycloneDX digest '+name);
    expected.delete(name);
  }
  assert.equal(expected.size,0,'missing CycloneDX entries');
}
