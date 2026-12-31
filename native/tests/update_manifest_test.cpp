// Adversarial verification suite for hardened 4-role threshold PQ TUF release verifier (SLUR2/
// SLUN2/SLUM2/SLUT2/SLUS2) and hardened cross-platform fs_atomic (V3 Phase 1 Sections 10 & 11).

#include "sealed/fs_atomic.hpp"
#include "sealed/update_manifest.hpp"

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using namespace sealed;
using namespace sealed::release_update;

namespace {

void expect(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path work = argc > 1 ? fs::path{argv[1]}
                                   : fs::temp_directory_path() / "sealed-update-manifest-v3-test";
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);
    const fs::path state_path = work / "update_state.slus2";

    // Provision 2-of-3 offline SLH-DSA-SHAKE-192s root keys (v1) + 2-of-3 new root keys (v2)
    // plus 3 strictly distinct online ML-DSA-65 delegated keys (Snapshot, Timestamp, Targets).
    const auto r1_a = crypto::RecoverySigningKey::generate();
    const auto r1_b = crypto::RecoverySigningKey::generate();
    const auto r1_c = crypto::RecoverySigningKey::generate();
    const std::vector<crypto::Bytes> root_v1_vks = {r1_a.export_public(), r1_b.export_public(),
                                                    r1_c.export_public()};

    const auto r2_a = crypto::RecoverySigningKey::generate();
    const auto r2_b = crypto::RecoverySigningKey::generate();
    const auto r2_c = crypto::RecoverySigningKey::generate();
    const std::vector<crypto::Bytes> root_v2_vks = {r2_a.export_public(), r2_b.export_public(),
                                                    r2_c.export_public()};

    const auto snap_sk = crypto::SigningKey::generate();
    const auto ts_sk = crypto::SigningKey::generate();
    const auto tgt_sk = crypto::SigningKey::generate();
    const auto snap_vk = snap_sk.export_public();
    const auto ts_vk = ts_sk.export_public();
    const auto tgt_vk = tgt_sk.export_public();

    // 1. Reusing any delegated role key MUST fail closed.
    bool reused_role_refused = false;
    try {
      (void)sign_root_metadata(1, 50000, 2, root_v1_vks, snap_vk, snap_vk, tgt_vk, {&r1_a, &r1_b});
    } catch (const Error&) {
      reused_role_refused = true;
    }
    expect(reused_role_refused, "root refuses duplicate delegated ML-DSA-65 role keys");

    // 2. Valid 2-of-3 threshold Root v1 -> Snapshot -> Timestamp -> platform-bound Targets +
    //    TOCTOU-safe file staging!
    const auto root1 =
        sign_root_metadata(1, 50000, 2, root_v1_vks, snap_vk, ts_vk, tgt_vk, {&r1_a, &r1_b});
    const auto root1_wire = encode_root_metadata(root1);

    const crypto::Bytes bin_v1 = {'S', 'E', 'A', 'L', 'E', 'D', '-', 'V', '3', '-', '0', '1'};
    const ArtifactEntry art1{"sealed-cli", "linux-x86_64", bin_v1.size(), compute_sha384(bin_v1)};
    const auto tgt1 = sign_targets_metadata(1, 20000, {art1}, tgt_sk);
    const auto tgt1_wire = encode_targets_metadata(tgt1);
    const auto snap1 = sign_snapshot_metadata(1, 18000, 1, tgt1_wire, snap_sk);
    const auto snap1_wire = encode_snapshot_metadata(snap1);
    const auto ts1 = sign_timestamp_metadata(1, 10500, 1, snap1_wire, ts_sk);
    const auto ts1_wire = encode_timestamp_metadata(ts1);

    // Threshold enforcement: 1-of-3 signature MUST be rejected when threshold == 2!
    const auto under_thresh =
        sign_root_metadata(1, 50000, 2, root_v1_vks, snap_vk, ts_vk, tgt_vk, {&r1_a});
    auto under_dup = under_thresh;
    under_dup.signatures.push_back(under_thresh.signatures[0]);  // duplicate signer stuffing!
    VerifierState st{0, 0, 0, 0, 2, root_v1_vks, {}, {}, {}, {}};
    bool dup_stuff_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, encode_root_metadata(under_dup), ts1_wire,
                                    snap1_wire, tgt1_wire, "sealed-cli", "linux-x86_64", bin_v1,
                                    10000);
    } catch (const Error&) {
      dup_stuff_refused = true;
    }
    expect(dup_stuff_refused, "duplicate signer threshold stuffing rejected");

    // Stage via TOCTOU-safe verify_and_stage_release_file!
    const fs::path dl_path = work / "downloaded.bin";
    const fs::path staged_path = work / "staged.bin";
    fs_atomic::write_file_atomic(dl_path, bin_v1);
    const auto verified1 = verify_and_stage_release_file(
        st, state_path, root1_wire, ts1_wire, snap1_wire, tgt1_wire, "sealed-cli", "linux-x86_64",
        dl_path, staged_path, 10000);
    expect(verified1.platform == "linux-x86_64" &&
               fs_atomic::read_file_bounded_no_symlink(staged_path) == bin_v1,
           "verified & atomically staged v1 via 2-of-3 SLH-DSA Root + Snapshot/Timestamp/Targets");

    // Exact same v1 metadata re-verified idempotently succeeds (digest matches SLUS2 pin).
    (void)verify_release_artifact(st, state_path, root1_wire, ts1_wire, snap1_wire, tgt1_wire,
                                  "sealed-cli", "linux-x86_64", bin_v1, 10005);
    expect(true, "identical equal-version metadata passes SHA-384 digest pin");

    // 3. Equal-version conflicting metadata attacks MUST FAIL CLOSED!
    const crypto::Bytes bin_evil = {'E', 'V', 'I', 'L', '-', 'V', '3', '-', '0', '1', '!', '!'};
    const ArtifactEntry art_evil{"sealed-cli", "linux-x86_64", bin_evil.size(),
                                 compute_sha384(bin_evil)};
    const auto tgt1_evil = sign_targets_metadata(1, 20000, {art_evil}, tgt_sk);
    const auto tgt1_evil_wire = encode_targets_metadata(tgt1_evil);
    const auto snap1_evil = sign_snapshot_metadata(1, 18000, 1, tgt1_evil_wire, snap_sk);
    const auto snap1_evil_wire = encode_snapshot_metadata(snap1_evil);
    const auto ts1_evil = sign_timestamp_metadata(1, 10500, 1, snap1_evil_wire, ts_sk);
    const auto ts1_evil_wire = encode_timestamp_metadata(ts1_evil);
    bool equal_ver_conflict_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, ts1_evil_wire, snap1_evil_wire,
                                    tgt1_evil_wire, "sealed-cli", "linux-x86_64", bin_evil, 10010);
    } catch (const Error&) {
      equal_ver_conflict_refused = true;
    }
    expect(equal_ver_conflict_refused,
           "conflicting signed metadata at identical version 1 rejected via SLUS2 SHA-384 pin");

    // Wrong-platform selector refused!
    bool wrong_plat_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, ts1_wire, snap1_wire, tgt1_wire,
                                    "sealed-cli", "macos-arm64", bin_v1, 10010);
    } catch (const Error&) {
      wrong_plat_refused = true;
    }
    expect(wrong_plat_refused, "mismatched platform selector rejected");

    // 4. Root version jump (1 -> 3) AND missing incoming-root co-signature MUST fail closed!
    const auto root_jump = sign_root_metadata(3, 90000, 2, root_v2_vks, snap_vk, ts_vk, tgt_vk,
                                              {&r1_a, &r1_b, &r2_a, &r2_b});
    bool jump_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, encode_root_metadata(root_jump), ts1_wire,
                                    snap1_wire, tgt1_wire, "sealed-cli", "linux-x86_64", bin_v1,
                                    10010);
    } catch (const Error&) {
      jump_refused = true;
    }
    expect(jump_refused, "non-sequential Root version jump (1 -> 3) rejected");

    const auto root2_no_new_auth =
        sign_root_metadata(2, 90000, 2, root_v2_vks, snap_vk, ts_vk, tgt_vk, {&r1_a, &r1_b});
    bool missing_new_auth_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, encode_root_metadata(root2_no_new_auth),
                                    ts1_wire, snap1_wire, tgt1_wire, "sealed-cli", "linux-x86_64",
                                    bin_v1, 10010);
    } catch (const Error&) {
      missing_new_auth_refused = true;
    }
    expect(missing_new_auth_refused,
           "Root rotation without incoming 2-of-3 threshold authorization rejected (TUF 5.3.5)");

    // 5. Valid sequential 2-of-3 -> 2-of-3 Root rotation (1 -> 2) with dual old+new signatures!
    const auto stale_v1_copy = st;  // keep stale in-memory copy to test stale-state defense!
    const auto root2 = sign_root_metadata(2, 90000, 2, root_v2_vks, snap_vk, ts_vk, tgt_vk,
                                          {&r1_b, &r1_c, &r2_a, &r2_c});
    const auto root2_wire = encode_root_metadata(root2);

    const crypto::Bytes bin_v2 = {'S', 'E', 'A', 'L', 'E', 'D', '-', 'V', '3', '-', '0', '2'};
    const ArtifactEntry art2{"sealed-cli", "linux-x86_64", bin_v2.size(), compute_sha384(bin_v2)};
    const auto tgt2 = sign_targets_metadata(2, 30000, {art2}, tgt_sk);
    const auto tgt2_wire = encode_targets_metadata(tgt2);
    const auto snap2 = sign_snapshot_metadata(2, 25000, 2, tgt2_wire, snap_sk);
    const auto snap2_wire = encode_snapshot_metadata(snap2);
    const auto ts2 = sign_timestamp_metadata(2, 15000, 2, snap2_wire, ts_sk);
    const auto ts2_wire = encode_timestamp_metadata(ts2);

    // Isolate one deadline at a time. Re-sign every dependent role so the same rotation
    // succeeds at its deadline and fails one second later from an independent v1 install.
    const auto prior = fs_atomic::read_file_bounded_no_symlink(state_path);
    for (const std::string role : {"Root", "Timestamp", "Snapshot", "Targets"}) {
      const std::uint64_t deadline = role == "Root" ? root2.expires_at : 15000;
      const auto targets = encode_targets_metadata(
          sign_targets_metadata(2, role == "Targets" ? deadline : 100000, {art2}, tgt_sk));
      const auto snapshot = encode_snapshot_metadata(
          sign_snapshot_metadata(2, role == "Snapshot" ? deadline : 100000, 2, targets, snap_sk));
      const auto timestamp = encode_timestamp_metadata(
          sign_timestamp_metadata(2, role == "Timestamp" ? deadline : 100000, 2, snapshot, ts_sk));
      for (const bool expired : {false, true}) {
        const auto dir = work / (role + (expired ? "-after" : "-at"));
        fs::create_directory(dir);
        const auto disk = dir / "state.slus2";
        const auto staged = dir / "staged.bin";
        const auto download = dir / "download.bin";
        fs_atomic::write_file_atomic(disk, prior);
        fs_atomic::write_file_atomic(staged, bin_v1);
        fs_atomic::write_file_atomic(download, bin_v2);
        auto candidate = load_verifier_state(disk);
        bool refused = false;
        try {
          (void)verify_and_stage_release_file(candidate, disk, root2_wire, timestamp, snapshot,
                                              targets, "sealed-cli", "linux-x86_64", download,
                                              staged, expired ? deadline + 1 : deadline);
        } catch (const Error& e) {
          if (!expired || !std::string(e.what()).starts_with(role + " metadata expired")) throw;
          refused = true;
        }
        const auto memory = dir / "memory.slus2";
        save_verifier_state(memory, candidate);
        const auto persisted = fs_atomic::read_file_bounded_no_symlink(disk);
        expect(fs_atomic::read_file_bounded_no_symlink(memory) == persisted &&
                   fs_atomic::read_file_bounded_no_symlink(download) == bin_v2,
               role + (expired ? " after expiry" : " at expiry") +
                   " keeps memory and disk consistent and preserves download");
        if (expired) {
          expect(refused && persisted == prior &&
                     fs_atomic::read_file_bounded_no_symlink(staged) == bin_v1,
                 role + " one second past expiry rejected without advancing or staging");
        } else {
          const auto saved = load_verifier_state(disk);
          expect(saved.root_version == 2 && saved.timestamp_version == 2 &&
                     saved.snapshot_version == 2 && saved.targets_version == 2 &&
                     saved.root_threshold == 2 && saved.pinned_root_vks == root_v2_vks &&
                     saved.last_root_sha384 == compute_sha384(root2_wire) &&
                     saved.last_timestamp_sha384 == compute_sha384(timestamp) &&
                     saved.last_snapshot_sha384 == compute_sha384(snapshot) &&
                     saved.last_targets_sha384 == compute_sha384(targets) &&
                     fs_atomic::read_file_bounded_no_symlink(staged) == bin_v2,
                 role + " accepted at inclusive expiry with rotated pins and exact staged bytes");
        }
      }
    }

    (void)verify_release_artifact(st, state_path, root2_wire, ts2_wire, snap2_wire, tgt2_wire,
                                  "sealed-cli", "linux-x86_64", bin_v2, 10200);
    expect(st.root_version == 2 && st.snapshot_version == 2 && st.targets_version == 2 &&
               st.pinned_root_vks == root_v2_vks,
           "verified v2 release with sequential dual-signed 2-of-3 SLH-DSA root rotation");

    // 6. Stale in-memory state defense: passing stale_v1_copy MUST reload disk v2 and reject v1!
    VerifierState stale = stale_v1_copy;
    bool stale_rollback_refused = false;
    try {
      (void)verify_release_artifact(stale, state_path, root1_wire, ts1_wire, snap1_wire, tgt1_wire,
                                    "sealed-cli", "linux-x86_64", bin_v1, 10200);
    } catch (const Error&) {
      stale_rollback_refused = true;
    }
    expect(stale_rollback_refused && stale.root_version == 2,
           "stale in-memory VerifierState reloaded persisted v2 and refused v1 rollback");

    // Freeze/expired Timestamp + 1-bit tamper + wrong-role key checks.
    bool freeze_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root2_wire, ts2_wire, snap2_wire, tgt2_wire,
                                    "sealed-cli", "linux-x86_64", bin_v2, 15100);
    } catch (const Error&) {
      freeze_refused = true;
    }
    expect(freeze_refused, "expired Timestamp rejected (freeze attack blocked)");

    crypto::Bytes bad_bin = bin_v2;
    bad_bin[0] ^= 0x80;
    bool tamper_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root2_wire, ts2_wire, snap2_wire, tgt2_wire,
                                    "sealed-cli", "linux-x86_64", bad_bin, 10200);
    } catch (const Error&) {
      tamper_refused = true;
    }
    expect(tamper_refused, "1-bit artifact tampering rejected");

    // 7. Adversarial fs_atomic tests: max_bytes ceiling, stale temp cleanup, and POSIX symlink refusal!
    bool oversize_refused = false;
    try {
      fs_atomic::write_file_atomic(work / "too_big.bin", bin_v2, 0600U, 4);
    } catch (const std::runtime_error&) {
      oversize_refused = true;
    }
    expect(oversize_refused, "fs_atomic enforces explicit max_bytes ceiling");

    const fs::path stale_tmp = work / "staged.bin.tmp.99999.1";
    fs_atomic::write_file_atomic(stale_tmp, bin_v1);
    expect(fs_atomic::cleanup_stale_temps(staged_path) == 1 && !fs::exists(stale_tmp),
           "fs_atomic cleanup_stale_temps removed leftover temp file");

#if !defined(_WIN32)
    const fs::path sym_target = work / "symlink_target.bin";
    fs::create_symlink(work / "staged.bin", sym_target);
    bool sym_write_refused = false;
    try {
      fs_atomic::write_file_atomic(sym_target, bin_v2);
    } catch (const std::runtime_error&) {
      sym_write_refused = true;
    }
    bool sym_read_refused = false;
    try {
      (void)fs_atomic::read_file_bounded_no_symlink(sym_target);
    } catch (const std::runtime_error&) {
      sym_read_refused = true;
    }
    expect(sym_write_refused && sym_read_refused,
           "fs_atomic rejects POSIX symlink write and read fail-closed");
#endif

    fs::remove_all(work, ec);
    std::cout << "release-update-manifest-verify-v3-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
