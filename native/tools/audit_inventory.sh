#!/usr/bin/env bash
# Supply a verified syft binary separately. Only lockfiles and the installed
# stage are considered. No access to source checkout local vaults or build caches.
set -euo pipefail
[[ $# == 3 && "$1" == /* && "$2" == /* && "$3" == /* && ! -e "$3" ]] || exit 64
root=$1 stage=$2 out=$3
mkdir "$out"
export SYFT_FILE_METADATA_SELECTION=all
export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=false
export SYFT_GOLANG_SEARCH_REMOTE_LICENSES=false SYFT_JAVA_USE_NETWORK=false
tmp=$(mktemp -d "$out/scan.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
mkdir -p inventory
for f in native/apps/desktop-tauri/Cargo.lock native/apps/react-ui/package-lock.json \
    native/research/{openmls,openmls/interop,pq_zk_admission}/Cargo.lock \
    native/research/pq_zk_admission/classical_comparison/package-lock.json \
    native/mobile/android/app/build.gradle.kts native/mobile/ios/Package.swift;do
  mkdir -p "inventory/$(dirname "$f")"
  cp "$root/$f" "inventory/$f"
done
test -s "$stage/native.cdx.json"
cp -R "$stage" inventory/installed
# Native manifest stays separate so imported CycloneDX contents cannot be
# mistaken for another discovery by the scanner.
mv inventory/installed/native.cdx.json "$out/native.cdx.json"
syft version > "$out/scanner.txt"
syft scan dir:inventory --source-name sealed-qualification --source-version "${SOURCE_DATE_EPOCH:?}" \
  --parallelism 2 -o "spdx-json=$out/dependencies.spdx.json" \
  -o "cyclonedx-json=$out/dependencies.cdx.json" -o "syft-json=$tmp/raw.json"
node --input-type=module - "$out" "$root" <<'JS'
import fs from 'node:fs';
import assert from 'node:assert/strict';
const dir=process.argv[2];
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'));
const {pathToFileURL}=await import('node:url');
const root=process.argv[3];
const {verifyInventory,sha256}=await import(pathToFileURL(root+'/native/tools/verify_inventory.mjs'));
const installed=fs.readdirSync('inventory/installed',{recursive:true})
  .filter(f=>fs.lstatSync('inventory/installed/'+f).isFile())
  .map(f=>[f,sha256(fs.readFileSync('inventory/installed/'+f))]);
verifyInventory(f=>fs.readFileSync(root+'/'+f),installed,f=>read(dir+'/'+f));
console.log('Inventory digests verified for',installed.length,'installed files and eight source inputs');
const native=read(dir+'/native.cdx.json').components;
const packages=read('raw.json').artifacts;
assert(native.length && packages.length);
const manifests=fs.readdirSync('inventory',{recursive:true}).filter(x=>x.endsWith('Cargo.lock')||x.endsWith('package-lock.json'));
assert.equal(manifests.length,6);
for(const path of manifests)assert(packages.some(p=>p.locations.some(l=>l.path.endsWith(path))),path);
assert(read(dir+'/dependencies.spdx.json').packages.length>0);
assert(read(dir+'/dependencies.cdx.json').components.length>0);
const rows=[];
for (const [group,source] of [['native',native],['discovered',packages]]){
  for(const p of source){
    const licenses=(p.licenses??[]).map(x=>x.license?.id||x.license?.name||x.spdxExpression||x.value).filter(Boolean);
    const row=[group,p.name,p.version??'',p.scope??p.type,licenses.join(' | ')||'NOASSERTION'];
    assert(row.every(s=>typeof s==='string' && !/[\r\n\t]/.test(s)));
    rows.push(row.join('\t'));
  }
}
fs.writeFileSync(dir+'/licenses.tsv',['source\tname\tversion\tscope_or_type\tdeclared_license',...rows.sort(),''].join('\n'));
console.log('native rows',native.length,'discovered rows',packages.length,'no declaration',rows.filter(x=>x.endsWith('NOASSERTION')).length);
JS
(cd "$out"; shasum -a 256 *.json *.tsv scanner.txt > SHA256SUMS)
