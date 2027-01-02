// Parse the direct load commands of a thin arm64 Mach-O, never execute it.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join, posix } from 'node:path';
import { pathToFileURL } from 'node:url';

export function imports(buf) {
  const u=i=>buf.readUInt32LE(i);
  assert(buf.length>=32 && u(0)===0xfeedfacf && u(4)===0x100000c && u(12)===2);
  const end=32+u(20);
  assert(end<=buf.length && u(16)<=u(20)/8);
  let at=32, minimum=null;
  const platform=[], external=[];
  for(let i=0;i<u(16);i++){
    assert(at+8<=end);
    const cmd=u(at), size=u(at+4);
    assert(size>=8 && size%8===0 && at+size<=end);
    if(cmd===0x32 || cmd===0x24){
      assert(size>=(cmd===0x32?24:16));
      if(cmd===0x32)assert.equal(u(at+8),1,'expected macOS');
      const n=u(at+(cmd===0x32?12:8));
      minimum=[n>>>16,(n>>>8)&255,n&255].join('.');
    }
    if([12,0x80000018,0x8000001f,0x20,0x80000023].includes(cmd)){
      assert(size>=24);
      const offset=u(at+8);
      assert(offset>=24 && offset<size);
      const last=buf.indexOf(0,at+offset);
      assert(last>at+offset && last<at+size);
      const path=buf.toString('utf8',at+offset,last);
      const system=posix.normalize(path)===path &&
        (path.startsWith('/System/Library/Frameworks/') || path.startsWith('/usr/lib/'));
      (system?platform:external).push(path);
    }
    at+=size;
  }
  assert(at===end && minimum && platform.length);
  return {sha256:createHash('sha256').update(buf).digest('hex'),minimum,
    platform:platform.sort(),external:external.sort()};
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const root=process.argv[2];
  const files=readdirSync(root).filter(x=>/^sealed-[a-z-]+$/.test(x)).sort();
  const bins=Object.fromEntries(files.map(name=>[name,imports(readFileSync(join(root,name)))]));
  for(const name of ['sealed-desktop','sealed-desktop-tauri','sealed-ui-shots','sealed-cli']){
    const linked=bins[name].external.some(x=>/(?:^|\/)Qt[A-Z]/.test(x));
    assert.equal(linked,['sealed-desktop','sealed-ui-shots'].includes(name),name+' Qt boundary');
  }
  console.log(JSON.stringify({scope:'arm64 macOS direct loads only',releaseApproved:false,bins},null,2));
}
