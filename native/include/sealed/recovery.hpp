#pragma once

// Account recovery (FIPS 205 SLH-DSA-SHAKE-192s offline authority), anti-confusable handle
// normalization, and deterministic symmetric safety numbers (V2-04 / V2.1 P04).
//
// Security invariants:
// - Offline SLH-DSA-SHAKE-192s recovery authority is strictly distinct from both ML-DSA-65
//   account root keys and ordinary device keys.
// - Root replacement requires BOTH a valid SLH-DSA-SHAKE-192s recovery signature AND a fresh
//   ML-DSA-65 proof-of-possession signature by the incoming root key, with monotonic epoch
//   and exact prev_root_vk digest binding. Unverified root replacement is always blocked.
// - Handle normalization fails closed against all non-ASCII/homoglyph/bidi/invisible characters.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sealed::recovery {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using AccountId = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;

struct Error : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// SLRA1: Dual-signed commitment binding account_id, initial ML-DSA-65 root_vk, and distinct
// offline SLH-DSA-SHAKE-192s recovery_vk.
struct RecoveryAnchor {
  AccountId account_id{};
  std::uint64_t created_at = 0;
  Bytes root_verify_key;       // 1952 B ML-DSA-65
  Bytes recovery_verify_key;   // 48 B SLH-DSA-SHAKE-192s
  crypto::Signature root_signature{};  // 3309 B ML-DSA-65
  Bytes recovery_signature;            // 16224 B SLH-DSA-SHAKE-192s
};

// SLRR1: Offline SLH-DSA-SHAKE-192s signed root-replacement transition with incoming root PoP.
struct RootRecoveryTransition {
  AccountId account_id{};
  std::uint64_t recovery_epoch = 1;  // strictly monotonic (>= 1)
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  Digest prev_root_digest{};         // SHA-256(prev ML-DSA-65 root_vk)
  Bytes new_root_verify_key;         // 1952 B incoming ML-DSA-65 root_vk
  std::string reason;                // bounded ASCII reason (<= 64 B)
  Bytes recovery_signature;          // 16224 B SLH-DSA-SHAKE-192s
  crypto::Signature new_root_pop{};  // 3309 B ML-DSA-65 PoP by new_root_verify_key
};

// Pinned peer identity view tracking active ML-DSA-65 root, pinned offline recovery anchor,
// and monotonic recovery epoch. Never permits silent root replacement.
struct PeerIdentityPin {
  AccountId account_id{};
  Bytes active_root_verify_key;
  Bytes recovery_verify_key;
  std::uint64_t recovery_epoch = 0;

  static PeerIdentityPin from_anchor(const RecoveryAnchor& anchor);

  // Verifies transition and updates active_root_verify_key + recovery_epoch ONLY on full pass.
  // Throws recovery::Error on any cryptographic, epoch, expiry, or binding failure.
  void apply_recovery(const RootRecoveryTransition& tr, std::uint64_t now);
};

RecoveryAnchor create_recovery_anchor(const AccountId& account_id,
                                      const crypto::SigningKey& root_key,
                                      const crypto::RecoverySigningKey& recovery_key,
                                      std::uint64_t created_at);
bool verify_recovery_anchor(const RecoveryAnchor& anchor);

Bytes encode_recovery_anchor_wire(const RecoveryAnchor& anchor);
RecoveryAnchor decode_recovery_anchor_wire(View wire);

RootRecoveryTransition create_root_recovery(const AccountId& account_id,
                                            std::uint64_t recovery_epoch,
                                            View prev_root_verify_key,
                                            const crypto::SigningKey& new_root_key,
                                            const crypto::RecoverySigningKey& recovery_key,
                                            std::uint64_t issued_at, std::uint64_t expires_at,
                                            std::string_view reason);
bool verify_root_recovery(const RootRecoveryTransition& tr, View pinned_recovery_vk,
                          View current_root_vk, std::uint64_t current_epoch, std::uint64_t now);

Bytes encode_root_recovery_wire(const RootRecoveryTransition& tr);
RootRecoveryTransition decode_root_recovery_wire(View wire);

// Strict fail-closed ASCII handle normalization preventing Unicode confusable impersonation:
// allows only [a-z0-9._-] (uppercase A-Z folded to lowercase), length 3..32, no leading/trailing
// '.' or '-', no consecutive "..". Rejects all non-ASCII, combining, bidi, or control bytes.
std::string normalize_handle(std::string_view raw);

// Symmetric, order-independent 60-digit safety number (12 groups of 5 digits) binding both
// peers' AccountIds and active ML-DSA-65 root verify keys.
std::string compute_safety_number(const AccountId& id_a, View root_vk_a, const AccountId& id_b,
                                  View root_vk_b);

}  // namespace sealed::recovery
