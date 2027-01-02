// Private post-processing of a collect.sh report. Neither source-file
// presence nor a successful digest match constitutes release clearance.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

const digest = (text,algorithm='sha256')=>createHash(algorithm).update(text).digest('hex');
const identity = (eco,row)=>{
  assert(['cargo','npm'].includes(eco) && row.name && row.version);
  const pin=eco==='cargo'?row.checksum:row.integrity;
  assert.match(pin,eco==='cargo'?/^[0-9a-f]{64}$/:/^sha512-[A-Za-z0-9+/]+={0,2}$/);
  return JSON.stringify([eco,row.name,row.version,pin]);
};

export function reconcile(input, supplement) {
  const matched=new Set(), extra=new Map();
  assert(input.target && Array.isArray(supplement));
  for(const row of supplement){
    const id=identity(row.ecosystem,row);
    assert(!extra.has(id),'ambiguous supplemental notice');
    const s=row.source;
    assert(s?.license?.trim() && s.text?.trim() && row.assessment?.trim());
    if(s.licenseBlob || s.repo || s.rev) {
      assert(s.repo && s.manifest && s.manifestText);
      assert.match(s.rev,/^[a-f0-9]{40}$/);
      assert.equal(digest('blob '+Buffer.byteLength(s.text)+'\0'+s.text,'sha1'),s.licenseBlob,
                   'upstream Git blob mismatch');
    }
    extra.set(id,row);
  }
  const output={target:input.target,releaseApproved:false,counts:{},entries:[]};
  for(const eco of ['cargo','npm']) {
    const seen=new Set(), counts={direct:0,supplemental:0,declaration:0,missing:0};
    assert(input[eco]?.length);
    for(const row of input[eco]) {
      const id=identity(eco,row);
      const slot=eco==='npm'?row.path:id;
      assert(slot && !seen.has(slot),'duplicate or empty location');
      seen.add(slot);
      const files=row.files;
      assert.equal(row.status,files.length?'review':'missing');
      for(const f of files) {
        assert(f.name && f.text.trim());
        assert.equal(digest(f.text),f.sha256,'corrupt archive text');
      }
      const add=extra.get(id);
      let evidence=files.length?'direct':'missing';
      if(add){
        assert(!files.length,'cannot replace an archive notice');
        if(eco==='cargo' && add.source.repo){
          const {rev,manifest,manifestText}=add.source;
          assert.deepEqual(row.origin,{rev,manifest,sha256:digest(manifestText)},
                           'supplement differs from published crate origin');
        }
        matched.add(id);
        // objc2 LICENSE.md describes a choice of licenses and SDK conditions.
        // It is a declaration. Never count it as a complete license text.
        evidence=add.source.repo==='madsmtm/objc2' ||
          /declaration only/i.test(add.assessment) ? 'declaration':'supplemental';
      }
      ++counts[evidence];
      output.entries.push({ecosystem:eco,...row,evidence,
        supplement:add && {...add,sha256:digest(add.source.text)}});
    }
    output.counts[eco]=counts;
  }
  assert.equal(matched.size,extra.size,'unmatched supplemental identity');
  return output;
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const [, ,src,supplement,dest]=process.argv;
  const read=file=>JSON.parse(readFileSync(file,'utf8'));
  const report=reconcile(read(src),read(supplement));
  writeFileSync(dest,JSON.stringify(report,null,2)+'\n',{flag:'wx',mode:0o600});
  console.log(JSON.stringify(report.counts));
  if(Object.values(report.counts).some(c=>c.missing || c.declaration)) process.exitCode=2;
}
