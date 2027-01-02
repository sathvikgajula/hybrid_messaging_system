// Bind each payload manifest to the actual checkout, including PR test merges.
// The replay obtains these values from GitHub independently of the archive.
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';

export function origin(commit, tree, run, attempt, platform) {
  for (const ref of [commit,tree]) assert.match(ref,/^[0-9a-f]{40}$/);
  for (const id of [run,attempt]) assert.match(id,/^[1-9][0-9]{0,18}$/);
  assert(['linux-x64','macos-arm64','windows-x64','android-arm64'].includes(platform));
  return JSON.stringify({version:1,commit,tree,run,attempt,platform})+'\n';
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url){
  const [dir,platform]=process.argv.slice(2);
  const git=ref=>execFileSync('git',['rev-parse',ref],{encoding:'utf8'}).trim();
  const head=git('HEAD');
  assert.equal(head,process.env.GITHUB_SHA);
  writeFileSync(join(dir,'origin.json'),origin(head,git('HEAD^{tree}'),process.env.GITHUB_RUN_ID,
    process.env.GITHUB_RUN_ATTEMPT,platform),{flag:'wx'});
}
