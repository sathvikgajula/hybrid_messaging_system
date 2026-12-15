#pragma once
// P1: Exact 16-Slot uint16 Private Workspace Kernel, Canonical Binary Codec (SWK1),
// Hiding Commitments, Single-Writer Parent Consumption, Idempotency & Outbox.
//
// Isolated under `native/research/workspace/` — never touches production D2b
// messaging wire formats and keeps Production Gates D and G CLOSED.
//
// Mathematical kernel over prime field F_{2^521 - 1} (no floating point, no
// secret-dependent indexing):
//   - State x[0..15] in [0, 65535]^16
//   - One-hot indicator b[0..15]:
//       b_i * (b_i - 1) == 0   for all i in 0..15
//       sum_{i=0}^{15} b_i == 1
//   - 16-bit range proof bits d[0..15] for new value v:
//       d_k * (d_k - 1) == 0   for all k in 0..15
//       sum_{k=0}^{15} d_k * 2^k == v
//   - Policy slot allowlist mask allow[0..15] in {0, 1}:
//       b_i * (1 - allow_i) == 0   for all i in 0..15
//   - Oblivious constant-shape update across all 16 slots:
//       y_i = x_i + b_i * (v - x_i)   for all i in 0..15

#include "../committee.hpp"
#include "sealed/codec.hpp"
#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace sealed::research::workspace {

using sealed::research::Byte;
using sealed::research::Bytes;
using sealed::research::Digest;
using sealed::research::View;
using sealed::research::F;
using sealed::research::Index;
using sealed::research::Key;
using sealed::research::Roster;
using sealed::research::label;
using sealed::research::require;

inline constexpr std::size_t kSlotCount = 16;
inline constexpr std::size_t kValueBits = 16;

struct WorkspaceState {
  std::array<std::uint16_t, kSlotCount> slots{};
  std::array<Byte, 32> salt{};

  bool operator==(const WorkspaceState& o) const noexcept {
    return slots == o.slots && salt == o.salt;
  }

  // Hiding domain-separated state commitment: sha256("sealed.ws.commit.v1" || salt || slots_le).
  Digest commitment() const {
    Bytes b;
    constexpr char kDom[] = "sealed.ws.commit.v1";
    b.insert(b.end(), reinterpret_cast<const Byte*>(kDom),
             reinterpret_cast<const Byte*>(kDom) + sizeof(kDom) - 1);
    b.insert(b.end(), salt.begin(), salt.end());
    for (std::uint16_t w : slots) {
      b.push_back(static_cast<Byte>(w & 0xFFu));
      b.push_back(static_cast<Byte>((w >> 8) & 0xFFu));
    }
    return crypto::sha256(b);
  }
};

struct WorkspacePolicy {
  Digest account_id{};
  Digest workspace_id{};
  Digest app_id{};
  std::array<Byte, kSlotCount> allowed_slots{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};

  Digest digest() const {
    Bytes b{'S', 'W', 'P', '1'};
    b.insert(b.end(), account_id.begin(), account_id.end());
    b.insert(b.end(), workspace_id.begin(), workspace_id.end());
    b.insert(b.end(), app_id.begin(), app_id.end());
    b.insert(b.end(), allowed_slots.begin(), allowed_slots.end());
    return crypto::sha256(b);
  }
};

struct WorkspaceIntent {
  Byte version = 1;
  Digest account_id{};
  Digest workspace_id{};
  Digest app_id{};
  Digest policy_digest{};
  std::uint64_t parent_epoch = 0;
  Digest parent_commit{};
  Digest idempotency_key{};
  std::uint16_t new_value = 0;
  std::array<Byte, kSlotCount> one_hot{};
  std::array<Byte, kValueBits> value_bits{};

  static WorkspaceIntent make_slot_write(const WorkspacePolicy& pol, std::uint64_t parent_epoch,
                                         const Digest& parent_commit, const Digest& idemp_key,
                                         std::size_t slot_index, std::uint16_t value) {
    require(slot_index < kSlotCount);
    WorkspaceIntent in{};
    in.version = 1;
    in.account_id = pol.account_id;
    in.workspace_id = pol.workspace_id;
    in.app_id = pol.app_id;
    in.policy_digest = pol.digest();
    in.parent_epoch = parent_epoch;
    in.parent_commit = parent_commit;
    in.idempotency_key = idemp_key;
    in.new_value = value;
    in.one_hot[slot_index] = 1;
    for (std::size_t k = 0; k < kValueBits; ++k) {
      in.value_bits[k] = static_cast<Byte>((value >> k) & 1u);
    }
    return in;
  }

  // Canonical fixed-width SWK1 binary serialization (zero trailing bytes, no floats).
  Bytes encode() const {
    Bytes b{'S', 'W', 'K', '1', version};
    auto add = [&](View v) { b.insert(b.end(), v.begin(), v.end()); };
    add(account_id);
    add(workspace_id);
    add(app_id);
    add(policy_digest);
    codec::append_u64(b, parent_epoch);
    add(parent_commit);
    add(idempotency_key);
    codec::append_u16(b, new_value);
    add(one_hot);
    add(value_bits);
    return b;
  }

  static constexpr std::size_t kEncodedBytes = 5 + 32 * 6 + 8 + 2 + kSlotCount + kValueBits;

  static WorkspaceIntent decode(View in) {
    if (in.size() != kEncodedBytes || in[0] != 'S' || in[1] != 'W' || in[2] != 'K' ||
        in[3] != '1' || in[4] != 1) {
      throw std::runtime_error("SWK1 malformed workspace intent (size/magic/version)");
    }
    WorkspaceIntent out{};
    out.version = in[4];
    std::size_t off = 5;
    auto take32 = [&](Digest& d) {
      std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
    };
    take32(out.account_id);
    take32(out.workspace_id);
    take32(out.app_id);
    take32(out.policy_digest);
    out.parent_epoch = codec::read_u64(in, off);
    take32(out.parent_commit);
    take32(out.idempotency_key);
    out.new_value = codec::read_u16(in, off);
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), kSlotCount, out.one_hot.begin());
    off += kSlotCount;
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), kValueBits, out.value_bits.begin());
    off += kValueBits;
    require(off == in.size());
    return out;
  }

  Digest digest() const { return crypto::sha256(encode()); }
};

// Exact oblivious 16-slot uint16 private kernel over F_{2^521 - 1}.
// Checks EVERY arithmetic constraint before returning the updated state!
inline WorkspaceState evaluate_16slot_kernel(const WorkspacePolicy& pol,
                                             const WorkspaceState& parent,
                                             const WorkspaceIntent& intent,
                                             const std::array<Byte, 32>& next_salt) {
  require(intent.version == 1);
  require(intent.account_id == pol.account_id && intent.workspace_id == pol.workspace_id &&
          intent.app_id == pol.app_id && intent.policy_digest == pol.digest());
  require(intent.parent_commit == parent.commitment());
  require(intent.parent_epoch < std::numeric_limits<std::uint64_t>::max());
  require(intent.idempotency_key != Digest{});

  const F zero(0);
  const F one(1);

  // 1. One-hot indicator constraints: b_i * (b_i - 1) == 0 and sum(b_i) == 1 in F_{2^521 - 1}.
  //    AND policy allowlist constraint: b_i * (1 - allow_i) == 0.
  F sum_b(0);
  std::vector<F> b_field;
  b_field.reserve(kSlotCount);
  for (std::size_t i = 0; i < kSlotCount; ++i) {
    b_field.emplace_back(intent.one_hot[i]);
    if (b_field[i] * (b_field[i] - one) != zero) {
      throw std::runtime_error("kernel constraint failed: non-boolean one_hot bit");
    }
    const F allow_i(pol.allowed_slots[i] ? 1u : 0u);
    if (b_field[i] * (one - allow_i) != zero) {
      throw std::runtime_error("kernel constraint failed: target slot forbidden by policy");
    }
    sum_b = sum_b + b_field[i];
  }
  if (sum_b != one) {
    throw std::runtime_error("kernel constraint failed: sum(b_i) != 1");
  }

  // 2. 16-bit range proof constraints on new_value:
  //    d_k * (d_k - 1) == 0 and sum_{k=0}^{15} d_k * 2^k == v.
  F v_reconstructed(0);
  F pow2(1);
  for (std::size_t k = 0; k < kValueBits; ++k) {
    const F dk(intent.value_bits[k]);
    if (dk * (dk - one) != zero) {
      throw std::runtime_error("kernel constraint failed: non-boolean value bit");
    }
    v_reconstructed = v_reconstructed + dk * pow2;
    pow2 = pow2 + pow2;
  }
  const F v_field(intent.new_value);
  if (v_reconstructed != v_field) {
    throw std::runtime_error("kernel constraint failed: 16-bit range decomposition mismatch");
  }

  // 3. Oblivious constant-shape update across ALL 16 slots: y_i = x_i + b_i * (v - x_i).
  WorkspaceState next{};
  next.salt = next_salt;
  for (std::size_t i = 0; i < kSlotCount; ++i) {
    const F x_i(parent.slots[i]);
    const F y_i = x_i + b_field[i] * (v_field - x_i);
    std::array<Byte, 66> y_bytes{};
    y_i.encode(y_bytes);
    for (std::size_t z = 0; z < 64; ++z) require(y_bytes[z] == 0);
    next.slots[i] =
        static_cast<std::uint16_t>((std::uint16_t(y_bytes[64]) << 8) | std::uint16_t(y_bytes[65]));
  }
  return next;
}

struct CommitteeVote {
  Index member = 0;
  crypto::Signature signature{};
};

struct WorkspaceCert {
  Digest workspace_id{};
  Digest policy_digest{};
  Digest committee_id{};
  std::uint64_t committee_epoch = 0;
  std::uint64_t parent_epoch = 0;
  std::uint64_t new_epoch = 0;
  Digest parent_commit{};
  Digest new_commit{};
  Digest intent_digest{};
  std::vector<CommitteeVote> votes;

  Bytes body() const {
    Bytes b{'S', 'W', 'C', '1'};
    auto add = [&](View v) { b.insert(b.end(), v.begin(), v.end()); };
    add(workspace_id);
    add(policy_digest);
    add(committee_id);
    codec::append_u64(b, committee_epoch);
    codec::append_u64(b, parent_epoch);
    codec::append_u64(b, new_epoch);
    add(parent_commit);
    add(new_commit);
    add(intent_digest);
    return b;
  }

  Digest digest() const { return crypto::sha256(body()); }
};

inline View workspace_cert_domain() { return label("sealed.workspace.cert.v1"); }

inline void verify_workspace_cert(const Roster& active_roster, const Digest& active_committee_id,
                                  std::uint64_t active_committee_epoch, Index quorum_needed,
                                  const WorkspacePolicy& pol, const WorkspaceCert& cert) {
  require(cert.workspace_id == pol.workspace_id && cert.policy_digest == pol.digest());
  require(cert.committee_id == active_committee_id &&
          cert.committee_epoch == active_committee_epoch);
  require(cert.new_epoch == cert.parent_epoch + 1);
  const Bytes body = cert.body();
  std::set<Index> distinct_valid;
  for (const auto& v : cert.votes) {
    require(v.member >= 1 && v.member <= active_roster.size());
    require(distinct_valid.insert(v.member).second);
    require(crypto::VerificationKey::import_raw(active_roster.key(v.member))
                .verify(body, workspace_cert_domain(), v.signature));
  }
  require(distinct_valid.size() >= quorum_needed);
}

struct CommittedOutboxEntry {
  std::uint64_t epoch = 0;
  Digest cert_digest{};
  Digest new_commit{};
  Digest idempotency_key{};
};

}  // namespace sealed::research::workspace
