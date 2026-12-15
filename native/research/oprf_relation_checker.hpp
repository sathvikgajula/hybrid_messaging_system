#pragma once
// P0.4: Executable RFC 9497 VOPRF(ristretto255, SHA-512) + OPRF-to-Pedersen-VSS
// Synthetic-Witness Relation Checker.
//
// HONESTY & SECURITY BOUNDARY:
//   - Implements RFC 9497 §§2-5 VOPRF(ristretto255, SHA-512) (mode 0x01) with
//     RFC 9380 / RFC 9496 `expand_message_xmd(SHA-512)`, verified against
//     official RFC 9497 Appendix A.1.2 test vectors.
//   - `verify_oprf_vss_relation()` is an EXECUTABLE PLAINTEXT-WITNESS RELATION
//     CHECKER for synthetic testing ONLY — it is NOT a zero-knowledge prover!
//   - Because no reviewed zero-knowledge proof of this relation is yet deployed,
//     `EnrollmentBinding::allow_unproven_oprf_to_vss_link` MUST remain `false`
//     in all real profiles.
//   - Ristretto255 VOPRF + Pedersen commitments are CLASSICAL (discrete-log).

#include "cts_malicious.hpp"

#include <openssl/sha.h>
#include <array>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace sealed::research::oprf_vss {

using namespace sealed::research::malicious_cts;

inline constexpr Byte kModeVoprf = 0x01;
inline constexpr std::string_view kSuiteId = "ristretto255-SHA512";

inline std::string voprf_context_string() {
  std::string s = "OPRFV1-";
  s.push_back(static_cast<char>(kModeVoprf));
  s.push_back('-');
  s.append(kSuiteId);
  return s;
}

inline std::array<Byte, 64> sha512_bytes(View in) {
  std::array<Byte, 64> out{};
  SHA512(in.data(), in.size(), out.data());
  return out;
}

inline void append_i2osp2(Bytes& dst, std::size_t v) {
  require(v <= 0xFFFFu);
  dst.push_back(static_cast<Byte>((v >> 8) & 0xFF));
  dst.push_back(static_cast<Byte>(v & 0xFF));
}

inline void append_str(Bytes& dst, std::string_view s) {
  dst.insert(dst.end(), reinterpret_cast<const Byte*>(s.data()),
             reinterpret_cast<const Byte*>(s.data() + s.size()));
}

// RFC 9380 §5.3.1 expand_message_xmd with SHA-512 (b_in_bytes=64, s_in_bytes=128).
inline std::array<Byte, 64> expand_message_xmd_sha512(View msg, std::string_view dst) {
  require(dst.size() <= 255);
  Bytes dst_prime;
  append_str(dst_prime, dst);
  dst_prime.push_back(static_cast<Byte>(dst.size()));

  Bytes msg_prime(128, 0);  // Z_pad = I2OSP(0, 128)
  append(msg_prime, msg);
  append_i2osp2(msg_prime, 64);  // l_i_b_str = I2OSP(64, 2)
  msg_prime.push_back(0x00);     // I2OSP(0, 1)
  append(msg_prime, dst_prime);

  const auto b0 = sha512_bytes(msg_prime);
  Bytes b1_in;
  append(b1_in, b0);
  b1_in.push_back(0x01);  // I2OSP(1, 1)
  append(b1_in, dst_prime);
  return sha512_bytes(b1_in);
}

inline RPoint hash_to_group(View msg) {
  const auto uniform = expand_message_xmd_sha512(msg, "HashToGroup-" + voprf_context_string());
  Element out{};
  require(crypto_core_ristretto255_from_hash(out.data(), uniform.data()) == 0);
  return RPoint::from_bytes(out);
}

inline Scalar hash_to_scalar(View msg, std::string_view custom_dst = "") {
  const std::string dst =
      custom_dst.empty() ? ("HashToScalar-" + voprf_context_string()) : std::string(custom_dst);
  const auto uniform = expand_message_xmd_sha512(msg, dst);
  return Scalar::from_hash(uniform);
}

inline std::pair<Scalar, RPoint> derive_key_pair(View seed, View info) {
  Bytes derive_input(seed.begin(), seed.end());
  append_i2osp2(derive_input, info.size());
  append(derive_input, info);
  const std::string dst = "DeriveKeyPair" + voprf_context_string();
  for (unsigned counter = 0; counter < 256; ++counter) {
    Bytes buf = derive_input;
    buf.push_back(static_cast<Byte>(counter));
    Scalar sk = hash_to_scalar(buf, dst);
    if (!sk.is_zero()) {
      return {sk, RPoint::base_mul(sk)};
    }
  }
  throw std::runtime_error("DeriveKeyPair failed");
}

struct DleqProof {
  Scalar c{};
  Scalar s{};

  std::array<Byte, 64> encode() const {
    std::array<Byte, 64> out{};
    std::copy(c.bytes.begin(), c.bytes.end(), out.begin());
    std::copy(s.bytes.begin(), s.bytes.end(), out.begin() + 32);
    return out;
  }
};

// RFC 9497 §2.2.1 ComputeComposites (batch size 1)
inline std::pair<RPoint, RPoint> compute_composites_single(const RPoint& pkS, const RPoint& C,
                                                           const RPoint& D) {
  const std::string seed_dst = "Seed-" + voprf_context_string();
  Bytes seed_in;
  append_i2osp2(seed_in, pkS.bytes.size());
  append(seed_in, pkS.bytes);
  append_i2osp2(seed_in, seed_dst.size());
  append_str(seed_in, seed_dst);
  const auto seed = sha512_bytes(seed_in);

  Bytes di_in;
  append_i2osp2(di_in, seed.size());
  append(di_in, seed);
  append_i2osp2(di_in, 0);  // index i = 0
  append_i2osp2(di_in, C.bytes.size());
  append(di_in, C.bytes);
  append_i2osp2(di_in, D.bytes.size());
  append(di_in, D.bytes);
  append_str(di_in, "Composite");
  const Scalar di = hash_to_scalar(di_in);
  return {C.mul(di), D.mul(di)};
}

inline Scalar dleq_challenge(const RPoint& pkS, const RPoint& M, const RPoint& Z,
                             const RPoint& t2, const RPoint& t3) {
  Bytes transcript;
  auto add_pt = [&](const RPoint& p) {
    append_i2osp2(transcript, p.bytes.size());
    append(transcript, p.bytes);
  };
  // RFC 9497 §2.2.1: Bm = SerializeElement(pkS), a0 = M, a1 = Z, a2 = t2, a3 = t3.
  add_pt(pkS);
  add_pt(M);
  add_pt(Z);
  add_pt(t2);
  add_pt(t3);
  append_str(transcript, "Challenge");
  return hash_to_scalar(transcript);
}

inline DleqProof generate_proof_single(const Scalar& k, const RPoint& pkS, const RPoint& C,
                                       const RPoint& D, const Scalar& r) {
  auto [M, Z] = compute_composites_single(pkS, C, D);
  const RPoint t2 = RPoint::base_mul(r);
  const RPoint t3 = M.mul(r);
  const Scalar c = dleq_challenge(pkS, M, Z, t2, t3);
  const Scalar s = r - (c * k);
  return {c, s};
}

inline bool verify_proof_single(const RPoint& pkS, const RPoint& C, const RPoint& D,
                                const DleqProof& proof) {
  if (pkS.is_identity() || C.is_identity() || D.is_identity()) return false;
  auto [M, Z] = compute_composites_single(pkS, C, D);
  const RPoint t2 = RPoint::base_mul(proof.s) + pkS.mul(proof.c);
  const RPoint t3 = M.mul(proof.s) + Z.mul(proof.c);
  const Scalar expected_c = dleq_challenge(pkS, M, Z, t2, t3);
  return proof.c == expected_c;
}

// RFC 9497 §3.3.2 VOPRF Finalize
inline std::array<Byte, 64> finalize_voprf(View input, const RPoint& unblinded) {
  Bytes buf;
  append_i2osp2(buf, input.size());
  append(buf, input);
  append_i2osp2(buf, unblinded.bytes.size());
  append(buf, unblinded.bytes);
  append_str(buf, "Finalize");
  return sha512_bytes(buf);
}

// Domain-separated OPRF input binding ceremony, member, roster, policy, and guardian secret.
inline Bytes build_guardian_oprf_input(const Digest& ceremony_id, Index member_id,
                                       const Digest& roster_digest, const Digest& policy_digest,
                                       View guardian_secret) {
  Bytes m{'S', 'O', 'P', 'R', 'F', '1'};
  append(m, ceremony_id);
  codec::append_u32(m, static_cast<std::uint32_t>(member_id));
  append(m, roster_digest);
  append(m, policy_digest);
  codec::append_u32(m, static_cast<std::uint32_t>(guardian_secret.size()));
  append(m, guardian_secret);
  return m;
}

inline Scalar derive_vss_coordinate(const std::array<Byte, 64>& oprf_output,
                                    const Digest& ceremony_id, Index member_id) {
  Bytes buf{'S', 'V', 'S', 'S', 'X', '1'};
  append(buf, oprf_output);
  append(buf, ceremony_id);
  codec::append_u32(buf, static_cast<std::uint32_t>(member_id));
  return hash_to_scalar(buf, "sealed.oprf-to-vss.coord.v1");
}

struct OprfVssStatement {
  Digest ceremony_id{};
  Index member_id = 0;
  Digest roster_digest{};
  Digest policy_digest{};
  RPoint server_pk{};
  RPoint blinded_element{};
  RPoint evaluated_element{};
  DleqProof dleq_proof{};
  RPoint pedersen_commitment{};  // C = x*G + r*H
  RPoint vss_constant_commit{};  // V_0 of member's Pedersen-VSS polynomial
  Digest transcript_digest{};

  Digest compute_transcript_digest() const {
    Bytes b{'S', 'O', 'V', 'R', '1'};
    append(b, ceremony_id);
    codec::append_u32(b, static_cast<std::uint32_t>(member_id));
    append(b, roster_digest);
    append(b, policy_digest);
    append(b, server_pk.bytes);
    append(b, blinded_element.bytes);
    append(b, evaluated_element.bytes);
    auto pr = dleq_proof.encode();
    append(b, pr);
    append(b, pedersen_commitment.bytes);
    append(b, vss_constant_commit.bytes);
    return crypto::sha256(b);
  }
};

// Plaintext witness (held ONLY by the guardian in real deployments; passed here
// strictly to an executable synthetic-witness relation checker, NOT a ZK prover!).
struct OprfVssWitness {
  Bytes guardian_secret;
  Scalar blind{};
  Scalar pedersen_blinding{};
  Scalar x_coord{};
  RPoint unblinded_element{};
  std::array<Byte, 64> oprf_output{};
};

// Executable synthetic-witness relation checker for P0.4:
// Verifies EVERY mathematical and domain-binding invariant connecting the
// RFC 9497 VOPRF evaluation to the member's Pedersen-VSS constant term `V_0`.
inline bool verify_oprf_vss_relation(const OprfVssStatement& stmt, const OprfVssWitness& wit,
                                     std::string* reason_out = nullptr) {
  auto fail = [&](const char* r) {
    if (reason_out) *reason_out = r;
    return false;
  };
  if (stmt.ceremony_id == Digest{} || stmt.member_id == 0 || stmt.roster_digest == Digest{} ||
      stmt.policy_digest == Digest{}) {
    return fail("missing ceremony/member/roster/policy binding");
  }
  if (wit.guardian_secret.size() < 16) return fail("guardian secret too short");
  if (wit.blind.is_zero()) return fail("zero OPRF blind scalar");
  if (stmt.server_pk.is_identity() || stmt.blinded_element.is_identity() ||
      stmt.evaluated_element.is_identity()) {
    return fail("identity group element in VOPRF statement");
  }
  if (stmt.transcript_digest != stmt.compute_transcript_digest()) {
    return fail("transcript digest mismatch");
  }
  const Bytes m = build_guardian_oprf_input(stmt.ceremony_id, stmt.member_id, stmt.roster_digest,
                                            stmt.policy_digest, wit.guardian_secret);
  const RPoint H_m = hash_to_group(m);
  if (!(H_m.mul(wit.blind) == stmt.blinded_element)) {
    return fail("blinded element != blind * HashToGroup(m)");
  }
  if (!verify_proof_single(stmt.server_pk, stmt.blinded_element, stmt.evaluated_element,
                           stmt.dleq_proof)) {
    return fail("RFC 9497 DLEQ proof verification failed");
  }
  const RPoint expected_N = stmt.evaluated_element.mul(wit.blind.inv());
  if (!(expected_N == wit.unblinded_element)) {
    return fail("unblinded element != blind^-1 * evaluated_element");
  }
  const auto expected_out = finalize_voprf(m, expected_N);
  if (!crypto::ct_equal(expected_out, wit.oprf_output)) {
    return fail("RFC 9497 Finalize output mismatch");
  }
  const Scalar expected_x = derive_vss_coordinate(expected_out, stmt.ceremony_id, stmt.member_id);
  if (expected_x.is_zero() || !(expected_x == wit.x_coord)) {
    return fail("derived x coordinate zero or mismatched");
  }
  const RPoint expected_C = pedersen_commit(wit.x_coord, wit.pedersen_blinding);
  if (!(expected_C == stmt.pedersen_commitment)) {
    return fail("Pedersen commitment opening mismatch");
  }
  if (!(stmt.vss_constant_commit == stmt.pedersen_commitment)) {
    return fail("VSS constant term V_0 != Pedersen commitment C");
  }
  return true;
}

// Enrollment ledger enforcing duplicate and revoked member rejection per ceremony.
class EnrollmentLedger {
  Digest ceremony_id_{};
  std::set<Index> enrolled_;
  std::set<Index> revoked_;

 public:
  explicit EnrollmentLedger(Digest ceremony_id) : ceremony_id_(ceremony_id) {}

  void revoke_member(Index member_id) { revoked_.insert(member_id); }

  bool accept_enrollment(const OprfVssStatement& stmt, const OprfVssWitness& wit,
                         std::string* reason_out = nullptr) {
    if (stmt.ceremony_id != ceremony_id_) {
      if (reason_out) *reason_out = "ceremony_id mismatch";
      return false;
    }
    if (revoked_.contains(stmt.member_id)) {
      if (reason_out) *reason_out = "revoked guardian enrollment rejected";
      return false;
    }
    if (enrolled_.contains(stmt.member_id)) {
      if (reason_out) *reason_out = "duplicate guardian enrollment rejected";
      return false;
    }
    if (!verify_oprf_vss_relation(stmt, wit, reason_out)) return false;
    enrolled_.insert(stmt.member_id);
    return true;
  }
};

}  // namespace sealed::research::oprf_vss
