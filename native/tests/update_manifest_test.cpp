// PQ TUF-style Release Manifest & Anti-Rollback Verification Test (V2.1 P14).
// Cross-platform (Linux, macOS, Windows MSVC): exercises FIPS 205 SLH-DSA-SHAKE-192s offline Root,
// FIPS 204 ML-DSA-65 Targets & Timestamp delegation, SHA-384 artifact binding, root rotation,
// rollback refusal, freeze/expiry refusal, tamper refusal, and wrong-role key refusal.

#include "sealed/update_manifest.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using namespace sealed;
using namespace sealed::release_update;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path work = argc > 1 ? fs::path{argv[1]}
                                   : fs::temp_directory_path() / "sealed-update-manifest-test";
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);
    const fs::path state_path = work / "update_state.slus1";

    // Provision strictly separate PQ role keys.
    const auto root_v1_sk = crypto::RecoverySigningKey::generate();
    const auto root_v1_vk = root_v1_sk.export_public();
    const auto root_v2_sk = crypto::RecoverySigningKey::generate();
    const auto root_v2_vk = root_v2_sk.export_public();
    const auto targets_sk = crypto::SigningKey::generate();
    const auto targets_vk = targets_sk.export_public();
    const auto timestamp_sk = crypto::SigningKey::generate();
    const auto timestamp_vk = timestamp_sk.export_public();

    // Same key for Targets and Timestamp MUST be refused!
    bool same_role_refused = false;
    try {
      (void)sign_root_metadata(1, 50000, root_v1_vk, targets_vk, targets_vk, root_v1_sk);
    } catch (const Error&) {
      same_role_refused = true;
    }
    expect(same_role_refused, "root refuses identical Targets and Timestamp ML-DSA-65 keys");

    // 1. Valid release v1 verification & atomic anti-rollback state persistence.
    const auto root1 =
        sign_root_metadata(1, 50000, root_v1_vk, targets_vk, timestamp_vk, root_v1_sk);
    const auto root1_wire = encode_root_metadata(root1);

    const crypto::Bytes bin_v1 = {'S', 'E', 'A', 'L', 'E', 'D', '-', 'B', 'I', 'N', '-', 'V', '1'};
    const ArtifactEntry art1{"sealed-cli-v2.1.0", bin_v1.size(), compute_sha384(bin_v1)};
    const auto tgt1 = sign_targets_metadata(1, 20000, {art1}, targets_sk);
    const auto tgt1_wire = encode_targets_metadata(tgt1);
    const auto ts1 = sign_timestamp_metadata(1, 10500, 1, tgt1_wire, timestamp_sk);
    const auto ts1_wire = encode_timestamp_metadata(ts1);

    VerifierState st{0, 0, 0, root_v1_vk};
    const auto verified1 = verify_release_artifact(st, state_path, root1_wire, ts1_wire, tgt1_wire,
                                                   "sealed-cli-v2.1.0", bin_v1, 10000);
    expect(verified1.name == "sealed-cli-v2.1.0" && st.targets_version == 1 &&
               st.timestamp_version == 1,
           "verified v1 release via SLH-DSA-SHAKE-192s Root -> ML-DSA-65 Timestamp/Targets -> SHA-384");

    // Reload persisted anti-rollback state from disk.
    st = load_verifier_state(state_path);
    expect(st.root_version == 1 && st.targets_version == 1 && st.timestamp_version == 1,
           "reloaded atomic SLUS1 verifier state from disk");

    // 2. Negative checks: artifact tamper, expired timestamp (freeze), wrong role key.
    crypto::Bytes bin_bad = bin_v1;
    bin_bad.back() ^= 0x01;
    bool tamper_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, ts1_wire, tgt1_wire,
                                    "sealed-cli-v2.1.0", bin_bad, 10000);
    } catch (const Error&) {
      tamper_refused = true;
    }
    expect(tamper_refused, "1-bit artifact tampering rejected via SHA-384");

    bool freeze_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, ts1_wire, tgt1_wire,
                                    "sealed-cli-v2.1.0", bin_v1, 10600);
    } catch (const Error&) {
      freeze_refused = true;
    }
    expect(freeze_refused, "expired timestamp metadata rejected (freeze attack blocked)");

    // Wrong-role key: signing Timestamp with Targets key MUST fail!
    const auto wrong_ts = sign_timestamp_metadata(2, 20000, 1, tgt1_wire, targets_sk);
    bool wrong_role_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, encode_timestamp_metadata(wrong_ts),
                                    tgt1_wire, "sealed-cli-v2.1.0", bin_v1, 10000);
    } catch (const Error&) {
      wrong_role_refused = true;
    }
    expect(wrong_role_refused, "wrong-role ML-DSA-65 key (Targets signing Timestamp) rejected");

    // 3. Upgrade to v2 + signed SLH-DSA-SHAKE-192s Root key rotation (root_v1 -> root_v2),
    //    then confirm rollback to v1 is permanently refused!
    const auto root2 =
        sign_root_metadata(2, 90000, root_v2_vk, targets_vk, timestamp_vk, root_v1_sk);
    const auto root2_wire = encode_root_metadata(root2);

    const crypto::Bytes bin_v2 = {'S', 'E', 'A', 'L', 'E', 'D', '-', 'B', 'I', 'N', '-', 'V', '2'};
    const ArtifactEntry art2{"sealed-cli-v2.1.1", bin_v2.size(), compute_sha384(bin_v2)};
    const auto tgt2 = sign_targets_metadata(2, 30000, {art2}, targets_sk);
    const auto tgt2_wire = encode_targets_metadata(tgt2);
    const auto ts2 = sign_timestamp_metadata(2, 15000, 2, tgt2_wire, timestamp_sk);
    const auto ts2_wire = encode_timestamp_metadata(ts2);

    (void)verify_release_artifact(st, state_path, root2_wire, ts2_wire, tgt2_wire,
                                  "sealed-cli-v2.1.1", bin_v2, 10200);
    expect(st.root_version == 2 && st.targets_version == 2 && st.pinned_root_vk == root_v2_vk,
           "verified v2 release with signed SLH-DSA-SHAKE-192s offline root rotation");

    // Attempt rollback to v1 (root1 / ts1 / tgt1) -> MUST fail closed!
    bool rollback_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, root1_wire, ts1_wire, tgt1_wire,
                                    "sealed-cli-v2.1.0", bin_v1, 10200);
    } catch (const Error&) {
      rollback_refused = true;
    }
    expect(rollback_refused, "version rollback to v1 permanently refused");

    // Confirm root_v3 signed by new root_v2_sk succeeds while old root_v1_sk can no longer sign!
    const auto root3_bad =
        sign_root_metadata(3, 95000, root_v2_vk, targets_vk, timestamp_vk, root_v1_sk);
    bool old_root_refused = false;
    try {
      (void)verify_release_artifact(st, state_path, encode_root_metadata(root3_bad), ts2_wire,
                                    tgt2_wire, "sealed-cli-v2.1.1", bin_v2, 10200);
    } catch (const Error&) {
      old_root_refused = true;
    }
    expect(old_root_refused, "superseded offline root key rejected after rotation");

    fs::remove_all(work, ec);
    std::cout << "release-update-manifest-verify-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
