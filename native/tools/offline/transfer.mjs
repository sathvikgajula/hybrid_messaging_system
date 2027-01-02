// Linux per-process observations. This is not an aggregate cgroup limit.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

export function transferReport(log, checkout) {
  const lines = log.trimEnd().split('\n');
  assert.match(checkout, /^[a-f0-9]{40}$/);
  assert.equal(lines.shift(), checkout);
  const once = value => assert.equal(lines.filter(x => x === value).length, 1, value);
  once('soak_backend=tink-helper-process');
  once('file-soak-ok bytes=4294967296');
  once('network-soak-ok bytes=4294967296 backend=tink-helper-process');
  const recovered = lines.filter(x => x.startsWith('stage_reconstruct_decrypt_sec='));
  assert.equal(recovered.length, 2);
  for (const row of recovered) assert.match(row, / recovered_bytes=4294967296 sha256_match=true /);
  const peaks = {};
  for (const kind of ['local', 'network']) {
    const times = lines.filter(x => x.startsWith(kind + '_sec='));
    assert.equal(times.length, 1);
    const match = new RegExp('^'+kind+'_sec=[0-9]+[.][0-9]+ '+kind+'_maxrss_kib=([1-9][0-9]*)$').exec(times[0]);
    assert(match && Number(match[1]) <= 32768, kind + ' RSS missing or exceeds 32 MiB');
    peaks[kind] = Number(match[1]);
  }
  const expected = ['rss_mib','rss_mib','rss_mib','rss_mib','peak_rss_mib','uploader_rss_mib',
    'max_daemon_rss_mib','downloader_rss_mib','max_daemon_rss_mib','parent_rss_mib',
    'max_child_rss_mib','max_daemon_rss_mib'];
  const observed = [];
  for (const row of lines.filter(x => x.startsWith('stage_'))) {
    for (const field of row.split(' ')) {
      if (!field.includes('rss_mib=')) continue;
      const match = /^([a-z_]+)=([0-9]+[.][0-9]+)$/.exec(field);
      assert(match && +match[2] > 0 && +match[2] <= 32, 'invalid stage RSS or exceeds 32 MiB');
      observed.push(match[1]);
    }
  }
  assert.deepEqual(observed, expected);
  return {bytes: 4294967296, perProcessPeakKiB: peaks,
    logSha256: createHash('sha256').update(log).digest('hex')};
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url)
  console.log(JSON.stringify(transferReport(readFileSync(process.argv[2], 'utf8'), process.argv[3])));
