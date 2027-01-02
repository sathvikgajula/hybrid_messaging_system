import test from 'node:test';
import assert from 'node:assert/strict';
import {origin} from './platform.mjs';

test('platform evidence binds every coordinate, rejecting missing and invalid inputs',()=>{
  const args=['a'.repeat(40),'b'.repeat(40),'12345','2','windows-x64'];
  const original=origin(...args);
  const changes=['c'.repeat(40),'d'.repeat(40),'12346','1','android-arm64'];
  for (const [i,x] of changes.entries()){
    assert.notEqual(origin(...args.with(i,x)),original);
    for (const invalid of ['','0','undefined',undefined])assert.throws(()=>origin(...args.with(i,invalid)));
  }
});
