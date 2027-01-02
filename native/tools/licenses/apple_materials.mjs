// Private reviewer tool. Supply the extracted #200 archive and an empty destination.
// Run from the repository root. All texts stay outside the source checkout.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {reconcile} from './supplement.mjs';

const [, ,src,dest]=process.argv;
const hash=(v,alg='sha256')=>createHash(alg).update(v).digest('hex');
const read=(file,digest)=>{
  const b=readFileSync(join(src,file));
  if(digest)assert.equal(hash(b),digest,file);
  return JSON.parse(b);
};
const pins={
  'native/apps/desktop-tauri/Cargo.lock':'4180488beeb465c3bd1a7f148fc6751ea6ce2ed1c773f77b348de41a1bade2f9',
  'native/apps/react-ui/package-lock.json':'8e28838fefc4bf47382cef767ae3fb1db7a3f592b84fbaafdb595ea6d04d1ced'
};
for(const [file,digest] of Object.entries(pins))assert.equal(hash(readFileSync(file)),digest,file);
const reviewed=read('Current/review.json','7a2be5b42745a4f48dd66b2985d4b208de4d391b583f3c3647fd1c2cdfd23844');
const report=reconcile(read('Current/notices.json'),read('Baseline198/Apple/supplement.json'));
assert(hash(JSON.stringify(reviewed))===hash(JSON.stringify(report)),'review or supplemental identity changed');
const history=read('Attribution/history.json','0e72f4831721ad83d09067276be33113cc59857d7d5684acfe76de1f9e58437d');
const texts=new Map();
function add(text) {
  assert(text.trim());
  const id=hash(text);
  texts.set(id,text);
  return id;
}
const upstream={};
for(const f of history.files){
  const data=readFileSync(join(src,'Attribution',f.file));
  const blob=Buffer.concat([Buffer.from('blob '+data.length+'\0'),data]);
  assert.equal(hash(blob,'sha1'),f.blob,f.file);
  assert(Buffer.from(data.toString('utf8')).equals(data));
  if(f.file.endsWith('.txt'))upstream[f.file]={...f,sha256:add(data.toString('utf8'))};
}
const entries=report.entries.map(row=>{
  const {ecosystem,name,version,license,path,checksum,integrity,origin,evidence}=row;
  const materials=row.files.map(f=>({kind:'published',file:f.name,sha256:add(f.text)}));
  const source=row.supplement?.source;
  if(source)materials.push({kind:evidence,repo:source.repo,rev:source.rev,
    file:source.license,blob:source.licenseBlob,sha256:add(source.text)});
  if(evidence==='declaration'){
    assert.equal(ecosystem,'cargo');
    assert.equal(source.repo,'madsmtm/objc2');
    assert.equal(source.licenseBlob,history.declaration);
    assert(history.pins.includes(origin.rev));
    assert(['MIT','Zlib OR Apache-2.0 OR MIT'].includes(license));
    const terms=['MIT','Steven-Sheldon'];
    if(license!=='MIT')terms.push('APACHE','ZLIB');
    for(const term of terms){
      const f=upstream['LICENSE-'+term+'.txt'];
      materials.push({kind:'historical reference',...f});
    }
  }
  assert(materials.some(x=>x.kind!=='declaration'));
  return {ecosystem,name,version,license,path,checksum,integrity,origin,evidence,materials};
});
const historical=entries.filter(x=>x.evidence==='declaration');
assert.equal(historical.length,10);
assert.equal(entries.length,364);
const scope='macOS arm64 Rust dependency closure and production npm locations only';
const caveat='Review copy. Historical references retain both generations of notices. They were not distributed in the ten crates. Attribution, SDK terms, applicable licenses, source obligations and final bundled binaries require review.';
const summary={scope,caveat,pins,releaseApproved:false,counts:report.counts,locations:entries.length,
  historical:historical.length,withoutMaterials:0,uniqueTexts:texts.size,entries};
const out=[scope,caveat,'','Index by SHA-256'];
for(const e of entries){
  out.push('',[e.ecosystem,e.name,e.version,e.path,e.license].filter(Boolean).join(' '));
  for(const m of e.materials)out.push('  '+[m.sha256,m.kind,m.file].join(' '));
}
for(const [id,text] of texts)out.push('','===== SHA-256 '+id+' =====',text);
mkdirSync(dest,{recursive:true,mode:0o700});
for(const [file,data] of [['coverage.json',JSON.stringify(summary,null,2)],['THIRD_PARTY_NOTICES.txt',out.join('\n')]]){
  writeFileSync(join(dest,file),data+'\n',{flag:'wx',mode:0o600});
}
console.log(JSON.stringify({...summary,entries:undefined}));
