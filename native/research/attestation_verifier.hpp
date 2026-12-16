#pragma once

// Isolated Research Module (MOD-D2-RATS):
// Independent Offline RATS-Inspired Attestation Verifier (RFC 9334 architecture,
// internal prototype binary claim envelope `SEAT1` — NOT RFC 9711 CBOR/COSE EAT)
// for the 11-Node Core Photon-to-Eye (P2) Path + 2 Mandatory A/V Branches (13 nodes total).
//
// HONESTY & ARCHITECTURAL BOUNDARY:
//   - Models 100% offline ML-DSA-65 signed reference-value manifests & revocation lists
//     with explicit `max_collateral_age_s` staleness rejection (zero cloud / vendor API calls).
//   - Evaluates the 11 core display/compute nodes plus 2 mandatory A/V branches as a DAG,
//     requiring non-empty evidence provenance and independent measurement comparison against
//     signed reference values (never trusting self-asserted capability booleans).
//   - Strictly rejects `UnavailableProvider` and `SimulatorOnly` evidence for P2 admission.
//   - Software verifier prototype ONLY — does NOT fabricate physical TPM/PUF/GPU/HDCP silicon
//     or claim standards conformance to RFC 9711 CBOR/COSE EAT encodings.

#include "sealed/crypto.hpp"

#include <openssl/sha.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace sealed::research::rats {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

using Measurement48 = std::array<Byte, 48>;  // SHA-384
using Digest32 = std::array<Byte, 32>;       // SHA-256
using Nonce32 = std::array<Byte, 32>;

enum class PathNode : std::uint8_t {
  boot_root = 0,
  firmware = 1,
  memory_controller_puf = 2,
  cpu_tee = 3,
  input_iommu = 4,
  pcie_transfer = 5,
  gpu_vram = 6,
  compositor = 7,
  scanout = 8,
  display_bus = 9,
  panel_controller = 10,
  audio_capture_render = 11,
  camera_capture = 12,
};

inline constexpr std::size_t kCoreDisplayPathNodes = 11;
inline constexpr std::size_t kMandatoryAvBranchNodes = 2;
inline constexpr std::size_t kTotalP2GraphNodes = kCoreDisplayPathNodes + kMandatoryAvBranchNodes;
inline constexpr bool kUsesRfc9711CborCoseWire = false;  // Internal prototype binary `SEAT1` only

inline constexpr std::array<PathNode, kTotalP2GraphNodes> kP2OrderedPath = {
    PathNode::boot_root,
    PathNode::firmware,
    PathNode::memory_controller_puf,
    PathNode::cpu_tee,
    PathNode::input_iommu,
    PathNode::pcie_transfer,
    PathNode::gpu_vram,
    PathNode::compositor,
    PathNode::scanout,
    PathNode::display_bus,
    PathNode::panel_controller,
    PathNode::audio_capture_render,
    PathNode::camera_capture,
};

inline const char* node_name(PathNode n) noexcept {
  switch (n) {
    case PathNode::boot_root: return "boot_root";
    case PathNode::firmware: return "firmware";
    case PathNode::memory_controller_puf: return "memory_controller_puf";
    case PathNode::cpu_tee: return "cpu_tee";
    case PathNode::input_iommu: return "input_iommu";
    case PathNode::pcie_transfer: return "pcie_transfer";
    case PathNode::gpu_vram: return "gpu_vram";
    case PathNode::compositor: return "compositor";
    case PathNode::scanout: return "scanout";
    case PathNode::display_bus: return "display_bus";
    case PathNode::panel_controller: return "panel_controller";
    case PathNode::audio_capture_render: return "audio_capture_render";
    case PathNode::camera_capture: return "camera_capture";
  }
  return "unknown";
}

enum class EvidenceProviderKind : std::uint8_t {
  unavailable_provider = 0,
  simulator_only = 1,
  hardware_attested = 2,
};

inline void append_u64(Bytes& dst, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) dst.push_back(static_cast<Byte>((v >> (8 * i)) & 0xFFU));
}

inline Digest32 sha256_view(View v) {
  Digest32 out{};
  SHA256(v.data(), v.size(), out.data());
  return out;
}

inline Measurement48 sha384_label(std::string_view label) {
  Measurement48 out{};
  SHA384(reinterpret_cast<const unsigned char*>(label.data()), label.size(), out.data());
  return out;
}

// Offline ML-DSA-65 signed Reference Value Manifest (RATS Endorser collateral).
struct ReferenceValueManifest {
  std::uint64_t manifest_epoch = 0;
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  std::map<PathNode, Measurement48> expected_measurements;
  crypto::Signature endorser_sig{};

  Bytes signing_body() const {
    Bytes b;
    const char* magic = "SRVM1";
    b.insert(b.end(), reinterpret_cast<const Byte*>(magic),
             reinterpret_cast<const Byte*>(magic) + 5);
    append_u64(b, manifest_epoch);
    append_u64(b, issued_at);
    append_u64(b, expires_at);
    append_u64(b, expected_measurements.size());
    for (const auto& [node, meas] : expected_measurements) {
      b.push_back(static_cast<Byte>(node));
      b.insert(b.end(), meas.begin(), meas.end());
    }
    return b;
  }

  void sign(const crypto::SigningKey& sk) {
    const auto body = signing_body();
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'r', 'a', 't', 's', '.', 'r', 'v', '1'};
    endorser_sig = sk.sign(body, ctx);
  }

  bool verify(const crypto::VerificationKey& vk, std::uint64_t now) const {
    if (now < issued_at || now > expires_at) return false;
    const auto body = signing_body();
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'r', 'a', 't', 's', '.', 'r', 'v', '1'};
    return vk.verify(body, ctx, endorser_sig);
  }
};

// Offline ML-DSA-65 signed Revocation List (zero cloud OCSP/CRL calls).
struct RevocationList {
  std::uint64_t revocation_epoch = 0;
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  std::set<Measurement48> revoked_measurements;
  std::set<Digest32> revoked_attester_key_digests;
  crypto::Signature endorser_sig{};

  Bytes signing_body() const {
    Bytes b;
    const char* magic = "SRVL1";
    b.insert(b.end(), reinterpret_cast<const Byte*>(magic),
             reinterpret_cast<const Byte*>(magic) + 5);
    append_u64(b, revocation_epoch);
    append_u64(b, issued_at);
    append_u64(b, expires_at);
    append_u64(b, revoked_measurements.size());
    for (const auto& m : revoked_measurements) b.insert(b.end(), m.begin(), m.end());
    append_u64(b, revoked_attester_key_digests.size());
    for (const auto& k : revoked_attester_key_digests) b.insert(b.end(), k.begin(), k.end());
    return b;
  }

  void sign(const crypto::SigningKey& sk) {
    const auto body = signing_body();
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'r', 'a', 't', 's', '.', 'r', 'l', '1'};
    endorser_sig = sk.sign(body, ctx);
  }

  bool verify(const crypto::VerificationKey& vk, std::uint64_t now,
              std::uint64_t min_epoch) const {
    if (revocation_epoch < min_epoch) return false;
    if (now < issued_at || now > expires_at) return false;
    const auto body = signing_body();
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'r', 'a', 't', 's', '.', 'r', 'l', '1'};
    return vk.verify(body, ctx, endorser_sig);
  }
};

// Internal prototype binary `SEAT1` node evidence bundle (NOT RFC 9711 CBOR/COSE).
struct EatNodeEvidence {
  PathNode node = PathNode::boot_root;
  EvidenceProviderKind provider = EvidenceProviderKind::unavailable_provider;
  std::string evidence_provenance_id;  // Non-empty hardware/endorsement provenance identifier
  Nonce32 challenge_nonce{};
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  Measurement48 measurement{};
  Bytes attester_vk;
  crypto::Signature attester_sig{};

  Bytes signing_body() const {
    Bytes b;
    const char* magic = "SEAT1";
    b.insert(b.end(), reinterpret_cast<const Byte*>(magic),
             reinterpret_cast<const Byte*>(magic) + 5);
    b.push_back(static_cast<Byte>(node));
    b.push_back(static_cast<Byte>(provider));
    append_u64(b, evidence_provenance_id.size());
    b.insert(b.end(), reinterpret_cast<const Byte*>(evidence_provenance_id.data()),
             reinterpret_cast<const Byte*>(evidence_provenance_id.data() +
                                           evidence_provenance_id.size()));
    b.insert(b.end(), challenge_nonce.begin(), challenge_nonce.end());
    append_u64(b, issued_at);
    append_u64(b, expires_at);
    b.insert(b.end(), measurement.begin(), measurement.end());
    return b;
  }

  void sign(const crypto::SigningKey& sk) {
    attester_vk = sk.export_public();
    const auto body = signing_body();
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'e', 'a', 't', '.', 'v', '1'};
    attester_sig = sk.sign(body, ctx);
  }

  bool verify_sig() const {
    if (attester_vk.empty()) return false;
    try {
      auto vk = crypto::VerificationKey::import_raw(attester_vk);
      const auto body = signing_body();
      const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'e', 'a', 't', '.', 'v', '1'};
      return vk.verify(body, ctx, attester_sig);
    } catch (...) {
      return false;
    }
  }
};

struct AppraisalResult {
  bool admitted_p2 = false;
  std::string first_unqualified_node;
  std::string reason;
  std::size_t verified_nodes = 0;
  bool photon_and_acoustic_gaps_out_of_scope = true;
};

class OfflineRatsVerifier {
public:
  OfflineRatsVerifier(crypto::VerificationKey endorser_vk, std::uint64_t min_revocation_epoch,
                      std::uint64_t max_collateral_age_s = 86400)
      : endorser_vk_(std::move(endorser_vk)),
        min_revocation_epoch_(min_revocation_epoch),
        max_collateral_age_s_(max_collateral_age_s) {}

  AppraisalResult evaluate_p2_path(const ReferenceValueManifest& manifest,
                                   const RevocationList& revocations,
                                   const std::map<PathNode, EatNodeEvidence>& evidence,
                                   const Nonce32& expected_nonce, std::uint64_t now) {
    AppraisalResult res{};
    if (!manifest.verify(endorser_vk_, now) ||
        (now - manifest.issued_at) > max_collateral_age_s_) {
      res.first_unqualified_node = "offline_endorsement_manifest";
      res.reason = "invalid, expired, or stale offline ML-DSA-65 reference-value manifest";
      return res;
    }
    if (!revocations.verify(endorser_vk_, now, min_revocation_epoch_) ||
        (now - revocations.issued_at) > max_collateral_age_s_) {
      res.first_unqualified_node = "offline_revocation_list";
      res.reason = "invalid, expired, stale, or rolled-back offline ML-DSA-65 revocation list";
      return res;
    }
    // Advance monotonic revocation floor once authenticated.
    if (revocations.revocation_epoch > min_revocation_epoch_) {
      min_revocation_epoch_ = revocations.revocation_epoch;
    }

    for (PathNode node : kP2OrderedPath) {
      const auto ref_it = manifest.expected_measurements.find(node);
      if (ref_it == manifest.expected_measurements.end()) {
        res.first_unqualified_node = node_name(node);
        res.reason = "missing reference measurement in offline manifest";
        return res;
      }
      const auto ev_it = evidence.find(node);
      if (ev_it == evidence.end()) {
        res.first_unqualified_node = node_name(node);
        res.reason = "missing EAT evidence";
        return res;
      }
      const auto& ev = ev_it->second;
      if (ev.node != node) {
        res.first_unqualified_node = node_name(node);
        res.reason = "mismatched node identity in EAT claim";
        return res;
      }
      if (ev.provider != EvidenceProviderKind::hardware_attested) {
        res.first_unqualified_node = node_name(node);
        res.reason = (ev.provider == EvidenceProviderKind::simulator_only)
                         ? "simulator-only evidence refused for strict P2 profile"
                         : "unavailable hardware provider refused fail-closed";
        return res;
      }
      if (ev.evidence_provenance_id.empty()) {
        res.first_unqualified_node = node_name(node);
        res.reason = "missing hardware evidence provenance identifier";
        return res;
      }
      if (ev.challenge_nonce != expected_nonce) {
        res.first_unqualified_node = node_name(node);
        res.reason = "stale or replayed challenge nonce";
        return res;
      }
      if (now < ev.issued_at || now > ev.expires_at) {
        res.first_unqualified_node = node_name(node);
        res.reason = "expired or not-yet-valid EAT timestamp";
        return res;
      }
      if (!ev.verify_sig()) {
        res.first_unqualified_node = node_name(node);
        res.reason = "invalid EAT ML-DSA-65 signature";
        return res;
      }
      if (ev.measurement != ref_it->second) {
        res.first_unqualified_node = node_name(node);
        res.reason = "measurement mismatch against offline reference manifest";
        return res;
      }
      if (revocations.revoked_measurements.count(ev.measurement) != 0) {
        res.first_unqualified_node = node_name(node);
        res.reason = "measurement revoked in offline revocation list";
        return res;
      }
      if (revocations.revoked_attester_key_digests.count(sha256_view(ev.attester_vk)) != 0) {
        res.first_unqualified_node = node_name(node);
        res.reason = "attester key revoked in offline revocation list";
        return res;
      }
      ++res.verified_nodes;
    }

    res.admitted_p2 = true;
    res.reason = "all 13 P2 hardware/display/AV nodes verified against offline RATS collateral";
    return res;
  }

  std::uint64_t min_revocation_epoch() const noexcept { return min_revocation_epoch_; }

private:
  crypto::VerificationKey endorser_vk_;
  std::uint64_t min_revocation_epoch_ = 0;
  std::uint64_t max_collateral_age_s_ = 86400;
};

}  // namespace sealed::research::rats
