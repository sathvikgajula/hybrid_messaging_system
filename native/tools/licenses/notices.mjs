// Generate a private review set. Never substitute generic SPDX prose for a
// missing upstream copyright notice or treat an empty inventory as a pass.
import assert from 'node:assert/strict';
import {existsSync,lstatSync,readFileSync,readdirSync,writeFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {locks,sha} from './locks.mjs';

const json = p => JSON.parse(readFileSync(p,'utf8'));
const read = p => {
  const s=lstatSync(p);
  assert(s.isFile() && s.size>0 && s.size<=4*1024*1024,'invalid notice input');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(readFileSync(p));
  assert(!text.includes('\0') && text.trim().length,'empty or binary notice');
  return text;
};
export function npmRows(root,assets=new Set()) {
  const packages=json(join(root,'package-lock.json')).packages;
  const rows=[];
  for (const [path,p] of Object.entries(packages).sort(([a],[b])=>a<b?-1:1)) {
    if (!path || (p.dev&&!assets.has(path))) continue;
    assert.match(path,/^(?:node_modules\/(?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/?)+$/);
    const dir=join(root,path);
    const expected=p.name||path.split('node_modules/').at(-1);
    const row={path,scope:p.dev?"imported-asset":"runtime",name:expected,version:p.version,integrity:p.integrity,files:[]};
    assert.match(p.integrity,/^sha512-[A-Za-z0-9+/]+=*$/);
    rows.push(row);
    try {
      let part=root;
      for(const piece of path.split('/')){
        part=join(part,piece);
        assert(lstatSync(part).isDirectory(),'non-directory in installed path');
      }
    } catch(e) {
      if(e.code!=='ENOENT'||!p.optional)throw e;
      row.status='optional-absent';
      continue;
    }
    const manifest=JSON.parse(read(join(dir,'package.json')));
    assert.equal(manifest.name,expected);
    assert.equal(manifest.version,p.version);
    row.license=manifest.license||null;
    for(const name of readdirSync(dir).sort()){
      if(!/^(?:licen[cs]e|copying|notice|copyright|ofl)(?:[._-].*)?$/i.test(name))continue;
      const text=read(join(dir,name));
      row.files.push({name,sha256:sha(text),text});
    }
    row.status=row.license && row.files.some(f=>/^(?:licen[cs]e|copying|ofl)/i.test(f.name))
      ?'review':'missing';
  }
  for(const asset of assets)assert(rows.some(r=>r.path===asset&&r.status!=='optional-absent'),asset);
  assert(rows.some(r=>r.status!=='optional-absent'));
  return rows;
}

export function cargoRows(input,locked) {
  const rows=[];
  const keys=new Set();
  for(const {package:p,license} of input.crates){
    if (!p.source) {assert.equal(p.name,'sealed-desktop-tauri');continue;}
    assert(!keys.has(p.id)); keys.add(p.id);
    const entry=locked.find(l=>l.name===p.name && l.version===p.version && l.source===p.source);
    assert(entry?.sha256 && entry.locks.includes('native/apps/desktop-tauri/Cargo.lock'));
    const files=[];
    for(const l of input.licenses){
      for(const u of l.used_by.filter(u=>u.crate.id===p.id)){
        if(!l.text?.trim())continue;
        // cargo-about aggregates identical texts. The group's source_path
        // may belong to a different crate. Match this exact package's files.
        const dir=resolve(p.manifest_path,'..');
        const names=new Set(readdirSync(dir).filter(f=>/^(?:licen[cs]e|copying|notice|copyright|ofl)(?:[._-].*)?$/i.test(f)));
        for (const f of [p.license_file, u.path, l.source_path]) {
          if(f && resolve(dir,f).startsWith(dir+'/'))names.add(resolve(dir,f).slice(dir.length+1));
        }
        for(const name of [...names].sort()){
          const file=resolve(dir,name);
          if(!lstatSync(file).isFile())continue;
          const text=read(file);
          if(text.trim().replaceAll('\r\n','\n')===l.text.trim().replaceAll('\r\n','\n'))
            files.push({name,spdx:l.id,sha256:sha(text),text});
        }
      }
    }
    // Pin supplements to the original published manifest. The normalized
    // Cargo.toml generated for crates.io is not the upstream file.
    let origin;
    const dir=resolve(p.manifest_path,'..');
    if (!files.length && existsSync(join(dir,'.cargo_vcs_info.json')) &&
        existsSync(join(dir,'Cargo.toml.orig'))) {
      const vcs=JSON.parse(read(join(dir,'.cargo_vcs_info.json')));
      const rev=vcs.git?.sha1;
      if (!vcs.git?.dirty && /^[0-9a-f]{40}$/.test(rev) && typeof vcs.path_in_vcs==='string') {
        const manifest=[vcs.path_in_vcs,'Cargo.toml'].filter(Boolean).join('/');
        origin={rev,manifest,sha256:sha(read(join(dir,'Cargo.toml.orig')))};
      }
    }
    rows.push({name:p.name,version:p.version,checksum:entry.sha256,license,files,origin,
      status:files.length && !['Unknown','Ignore'].includes(license)?'review':'missing'});
  }
  assert(rows.length>0);
  return rows.sort((a,b)=>Buffer.compare(Buffer.from(a.name+'@'+a.version),Buffer.from(b.name+'@'+b.version)));
}

// npm's dev flag says how an input is installed. Imported CSS and fonts
// can still ship in compiled assets. Match bare imports against the lock.
export function styleInputs(css){
  const result=new Set();
  for(const match of css.matchAll(/@import\s+(?:url\(\s*)?["']([^"']+)["']/g)){
    const path=match[1];
    if(path.startsWith('.'))continue;
    const pkg=path.split('/').slice(0,path.startsWith('@')?2:1).join('/');
    result.add('node_modules/'+pkg);
  }
  return result;
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const [src,ui,report,out,target]=process.argv.slice(2);
  assert.match(target,/^[A-Za-z0-9_-]+$/);
  const npm=npmRows(ui,styleInputs(read(join(src,'native/apps/react-ui/src/styles/index.css'))));
  const cargo=cargoRows(json(report),locks(src));
  assert(!cargo.some(c=>['debug_tree','mls-rs'].includes(c.name)));
  const data={target,npm,cargo};
  writeFileSync(out,JSON.stringify(data,null,2)+'\n',{flag:'wx',mode:0o600});
  for(const [source,rows] of Object.entries({npm,cargo})){
    const count=status=>rows.filter(x=>x.status===status).length;
    console.log(source,'candidates',count('review'),'missing',count('missing'),
      'optional-absent',count('optional-absent'));
  }
  console.log('Private review set only. Distribution remains blocked.');
}
