import {test} from 'node:test';
import assert from 'node:assert/strict';
import {transferReport} from './transfer.mjs';

const commit = 'f'.repeat(40);
const success = 'stage_reconstruct_decrypt_sec=3.05 recovered_bytes=4294967296 sha256_match=true ';
const log = [commit, 'soak_backend=tink-helper-process',
  'stage_generate_sec=1 rss_mib=4.00',
  'stage_encrypt_sec=1 rss_mib=5.00', 'stage_resume_shard_sec=2 rss_mib=5.00',
  'stage_repair_2shards_sec=3 rss_mib=4.00', success+'peak_rss_mib=6.60',
  'file-soak-ok bytes=4294967296', 'local_sec=1.34 local_maxrss_kib=32768',
  'stage_upload_sigkill_resume_sec=5 uploader_rss_mib=5.00 max_daemon_rss_mib=6.55',
  'stage_download_3of5_sigkill_resume_sec=7 downloader_rss_mib=6.80 max_daemon_rss_mib=6.60',
  success+'parent_rss_mib=8.06 max_child_rss_mib=9.03 max_daemon_rss_mib=6.60',
  'network-soak-ok bytes=4294967296 backend=tink-helper-process',
  'network_sec=1.25 network_maxrss_kib=18432'].join('\n');
test('both transfers need a complete per-process record within 32 MiB', () => {
  assert.deepEqual(transferReport(log,commit).perProcessPeakKiB,{local:32768,network:18432});
  for (const [old, replacement] of [[commit,'a'.repeat(40)], ['32768','32769'], ['18432','0'],
    ['9.03','32.01'], ['6.55','NaN'], ['sha256_match=true','sha256_match=false'],
    ['uploader_rss_mib=5.00',''], ['network-soak-ok','incomplete']])
    assert.throws(() => transferReport(log.replace(old,replacement),commit));
  assert.throws(() => transferReport(log+'\nnetwork_sec=1.25 network_maxrss_kib=7',commit));
});
