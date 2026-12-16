#include "attestation_verifier.hpp"

#include <iostream>
#include <stdexcept>

using namespace sealed::research::rats;

namespace {
void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("attestation-rats FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}
}  // namespace

int main() {
  try {
    auto endorser_sk = sealed::crypto::SigningKey::generate();
    auto endorser_vk = sealed::crypto::VerificationKey::import_raw(endorser_sk.export_public());
    auto attester_sk = sealed::crypto::SigningKey::generate();

    const std::uint64_t now = 10000;
    Nonce32 nonce{};
    nonce.fill(0x42);

    // Build complete synthetic P2 reference manifest & evidence graph (test fixture ONLY).
    ReferenceValueManifest manifest{};
    manifest.manifest_epoch = 1;
    manifest.issued_at = 9000;
    manifest.expires_at = 20000;

    std::map<PathNode, EatNodeEvidence> full_evidence;
    for (PathNode n : kP2OrderedPath) {
      const auto meas = sha384_label(std::string("p2-ref-") + node_name(n));
      manifest.expected_measurements[n] = meas;

      EatNodeEvidence ev{};
      ev.node = n;
      ev.provider = EvidenceProviderKind::hardware_attested;
      ev.evidence_provenance_id = std::string("synthetic-hw-endorsement:") + node_name(n);
      ev.challenge_nonce = nonce;
      ev.issued_at = 9500;
      ev.expires_at = 11000;
      ev.measurement = meas;
      ev.sign(attester_sk);
      full_evidence[n] = std::move(ev);
    }
    manifest.sign(endorser_sk);

    RevocationList crl1{};
    crl1.revocation_epoch = 5;
    crl1.issued_at = 9500;
    crl1.expires_at = 15000;
    crl1.sign(endorser_sk);

    OfflineRatsVerifier verifier(std::move(endorser_vk), 5);

    // 1. Positive synthetic baseline: all 13 nodes attested & fresh -> admitted_p2 == true.
    {
      auto r = verifier.evaluate_p2_path(manifest, crl1, full_evidence, nonce, now);
      expect(r.admitted_p2 && r.verified_nodes == 13 && r.photon_and_acoustic_gaps_out_of_scope,
             "synthetic 13-node P2 path passes offline ML-DSA-65 RATS/EAT appraisal");
    }

    // 2. Exhaustively remove EVERY single node in kP2OrderedPath and verify exact first_unqualified_node!
    for (PathNode n : kP2OrderedPath) {
      auto partial = full_evidence;
      partial.erase(n);
      auto r = verifier.evaluate_p2_path(manifest, crl1, partial, nonce, now);
      if (r.admitted_p2 || r.first_unqualified_node != node_name(n)) {
        throw std::runtime_error(std::string("wrong first_unqualified_node for ") + node_name(n));
      }
    }
    expect(true, "every single missing node across all 13 P2 boundaries fails closed with exact name");

    // 3. UnavailableProvider and SimulatorOnly MUST be refused for strict P2!
    for (auto kind : {EvidenceProviderKind::unavailable_provider, EvidenceProviderKind::simulator_only}) {
      auto evs = full_evidence;
      evs[PathNode::panel_controller].provider = kind;
      evs[PathNode::panel_controller].sign(attester_sk);
      auto r = verifier.evaluate_p2_path(manifest, crl1, evs, nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "panel_controller",
             "UnavailableProvider / SimulatorOnly evidence rejected fail-closed at panel_controller");
    }

    // 4. Replayed / mismatched challenge nonce rejected.
    {
      Nonce32 wrong_nonce = nonce;
      wrong_nonce[0] ^= 0xFF;
      auto r = verifier.evaluate_p2_path(manifest, crl1, full_evidence, wrong_nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "boot_root",
             "replayed or mismatched challenge nonce rejected");
    }

    // 5. Expired EAT rejected.
    {
      auto r = verifier.evaluate_p2_path(manifest, crl1, full_evidence, nonce, 12000);
      expect(!r.admitted_p2 && r.first_unqualified_node == "boot_root",
             "expired EAT token rejected fail-closed");
    }

    // 6. Tampered EAT signature rejected.
    {
      auto evs = full_evidence;
      evs[PathNode::gpu_vram].attester_sig[0] ^= 0x01;
      auto r = verifier.evaluate_p2_path(manifest, crl1, evs, nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "gpu_vram",
             "tampered EAT ML-DSA-65 signature rejected at gpu_vram");
    }

    // 7. Forged offline endorsement manifest rejected.
    {
      auto bad_manifest = manifest;
      bad_manifest.endorser_sig[0] ^= 0x80;
      auto r = verifier.evaluate_p2_path(bad_manifest, crl1, full_evidence, nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "offline_endorsement_manifest",
             "forged offline reference-value manifest rejected");
    }

    // 8. Mid-session revocation (epoch 6 revokes gpu_vram measurement) + rollback rejection (epoch 5)!
    {
      RevocationList crl2 = crl1;
      crl2.revocation_epoch = 6;
      crl2.revoked_measurements.insert(manifest.expected_measurements[PathNode::gpu_vram]);
      crl2.sign(endorser_sk);

      auto r = verifier.evaluate_p2_path(manifest, crl2, full_evidence, nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "gpu_vram" &&
                 verifier.min_revocation_epoch() == 6,
             "mid-session revocation list epoch 6 immediately disqualifies gpu_vram");

      // Replaying older valid crl1 (epoch 5 < floor 6) MUST be rejected as rollback!
      auto rb = verifier.evaluate_p2_path(manifest, crl1, full_evidence, nonce, now);
      expect(!rb.admitted_p2 && rb.first_unqualified_node == "offline_revocation_list",
             "rollback to older signed revocation list epoch 5 rejected fail-closed");
    }

    // 9. Attester key compromise revocation, missing provenance & stale offline collateral.
    {
      auto evs_noprovenance = full_evidence;
      evs_noprovenance[PathNode::pcie_transfer].evidence_provenance_id.clear();
      evs_noprovenance[PathNode::pcie_transfer].sign(attester_sk);
      RevocationList crl_fresh{};
      crl_fresh.revocation_epoch = 7;
      crl_fresh.issued_at = 9500;
      crl_fresh.expires_at = 15000;
      crl_fresh.sign(endorser_sk);
      auto r_np = verifier.evaluate_p2_path(manifest, crl_fresh, evs_noprovenance, nonce, now);
      expect(!r_np.admitted_p2 && r_np.first_unqualified_node == "pcie_transfer",
             "missing hardware provenance ID rejected fail-closed at pcie_transfer");

      // Stale collateral check: manifest issued 9000, now=10000 (age=1000s), verifier max_age=500s
      OfflineRatsVerifier strict_freshness_verifier(
          sealed::crypto::VerificationKey::import_raw(endorser_sk.export_public()), 5, 500);
      auto r_stale =
          strict_freshness_verifier.evaluate_p2_path(manifest, crl1, full_evidence, nonce, now);
      expect(!r_stale.admitted_p2 &&
                 r_stale.first_unqualified_node == "offline_endorsement_manifest",
             "stale offline endorsement manifest exceeding max_collateral_age_s rejected");
      static_assert(!kUsesRfc9711CborCoseWire,
                    "prototype SEAT1 binary must not claim RFC 9711 CBOR/COSE wire conformance");

      RevocationList crl3{};
      crl3.revocation_epoch = 8;
      crl3.issued_at = 9500;
      crl3.expires_at = 15000;
      crl3.revoked_attester_key_digests.insert(sha256_view(attester_sk.export_public()));
      crl3.sign(endorser_sk);
      auto r = verifier.evaluate_p2_path(manifest, crl3, full_evidence, nonce, now);
      expect(!r.admitted_p2 && r.first_unqualified_node == "boot_root",
             "revoked attester key digest rejected fail-closed");
    }

    std::cout << "PASS: research-attestation-rats (RFC 9334/9711 offline ML-DSA-65 13-node P2 verifier)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
