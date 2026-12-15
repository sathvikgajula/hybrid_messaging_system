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
#include <mutex>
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

// ============================================================================
// Section 4: Unified Canonical Enrollment Statement (SOVS2), Pre-Enrolled
// Guardian Credential Binding, Fail-Closed Proof Verifier Interface, and
// Atomic Board-Head Enrollment Ledger.
//
// Design invariants:
//   - Keeps IETF RFC 9497 VOPRF(ristretto255, SHA-512) mode 0x01 bytes intact.
//   - Places all Sealed project bindings outside the RFC 9497 transcript in a
//     canonical fixed-field binary wire (`SOVS2`) with strict decode validation.
//   - Separates device ML-DSA-65 ceremony authorization (`ceremony_auth_sig`)
//     from pre-enrolled guardian credential binding (`credential_commitment`),
//     never repurposing a signing private key as a field element.
//   - Operational ZK verifier FAILS CLOSED (rejects missing proof, dev/mock
//     flags, unknown image IDs, and all unreviewed operational proofs) until an
//     independent reviewed ZK backend is integrated.
// ============================================================================

inline constexpr Byte kCanonicalEnrollmentSuiteVersion = 2;

struct PreEnrolledCredential {
  Index member_id = 0;
  Bytes device_vk;             // ML-DSA-65 public key in authenticated Roster
  Digest credential_commit{};  // H_cred = sha256("sealed.guardian.cred.v2" || acct || vk || salt || secret)

  Digest enrollment_record_digest() const {
    Bytes b{'S', 'G', 'E', 'R', '2'};
    codec::append_u32(b, static_cast<std::uint32_t>(member_id));
    codec::append_u32(b, static_cast<std::uint32_t>(device_vk.size()));
    append(b, device_vk);
    append(b, credential_commit);
    return crypto::sha256(b);
  }
};

inline Digest compute_preenrolled_credential_commit(const Digest& account_id, View device_vk,
                                                    View cred_salt, View cred_secret) {
  require(account_id != Digest{} && device_vk.size() == direct::kMlDsaPkBytes &&
          cred_salt.size() == 32 && cred_secret.size() >= 32);
  Bytes b;
  append_str(b, "sealed.guardian.cred.v2");
  append(b, account_id);
  append(b, device_vk);
  append(b, cred_salt);
  append(b, cred_secret);
  return crypto::sha256(b);
}

inline Digest compute_vss_commit_list_digest(const std::vector<RPoint>& vss_commits) {
  require(!vss_commits.empty() && vss_commits.size() <= 64);
  Bytes b{'S', 'V', 'S', 'L', '2'};
  codec::append_u32(b, static_cast<std::uint32_t>(vss_commits.size()));
  for (const auto& pt : vss_commits) {
    require(!pt.is_identity());
    append(b, pt.bytes);
  }
  return crypto::sha256(b);
}

inline Bytes derive_sovs2_oprf_input(const Digest& statement_context_digest, View cred_secret) {
  require(statement_context_digest != Digest{} && cred_secret.size() >= 32);
  auto sec = crypto::hkdf_sha384(cred_secret, statement_context_digest,
                                 label("sealed.sovs2.oprf-input.v2"), 32);
  return Bytes(sec.view().begin(), sec.view().end());
}

inline Scalar derive_sovs2_vss_coordinate(const std::array<Byte, 64>& rfc9497_finalize_out,
                                          const Digest& statement_context_digest, Index member_id) {
  Bytes buf{'S', 'V', 'S', 'S', 'X', '2'};
  append(buf, rfc9497_finalize_out);
  append(buf, statement_context_digest);
  codec::append_u32(buf, static_cast<std::uint32_t>(member_id));
  return hash_to_scalar(buf, "sealed.sovs2.coord.v2");
}

inline View sovs2_ceremony_auth_domain() { return label("sealed.sovs2.ceremony-auth.v2"); }

struct CanonicalEnrollmentStatement {
  Byte version = kCanonicalEnrollmentSuiteVersion;
  Digest account_id{};
  Digest ordered_roster_digest{};
  Digest committee_id{};
  std::uint64_t epoch = 0;
  Digest ceremony_nonce{};
  Index member_id = 0;
  Digest device_enrollment_digest{};
  RPoint server_pin{};
  Digest policy_digest{};
  std::uint32_t threshold = 0;
  Digest vss_commit_list_digest{};
  RPoint blinded_element{};
  RPoint evaluated_element{};
  DleqProof dleq_proof{};
  RPoint pedersen_commitment{};  // C = x*G + r*H
  RPoint vss_constant_commit{};  // V_0 = vss_commits[0]
  Digest verifier_image_id{};
  Signature ceremony_auth_sig{};  // ML-DSA-65 signature over unsigned_body()

  // Context digest binding public ceremony & member identity (input to HKDF + coord derivation).
  Digest context_digest() const {
    Bytes b{'S', 'O', 'V', 'C', '2', version};
    append(b, account_id);
    append(b, ordered_roster_digest);
    append(b, committee_id);
    codec::append_u64(b, epoch);
    append(b, ceremony_nonce);
    codec::append_u32(b, static_cast<std::uint32_t>(member_id));
    append(b, device_enrollment_digest);
    append(b, server_pin.bytes);
    append(b, policy_digest);
    codec::append_u32(b, threshold);
    return crypto::sha256(b);
  }

  Bytes unsigned_body() const {
    Bytes b{'S', 'O', 'V', 'S', '2', version};
    append(b, account_id);
    append(b, ordered_roster_digest);
    append(b, committee_id);
    codec::append_u64(b, epoch);
    append(b, ceremony_nonce);
    codec::append_u32(b, static_cast<std::uint32_t>(member_id));
    append(b, device_enrollment_digest);
    append(b, server_pin.bytes);
    append(b, policy_digest);
    codec::append_u32(b, threshold);
    append(b, vss_commit_list_digest);
    append(b, blinded_element.bytes);
    append(b, evaluated_element.bytes);
    auto pr = dleq_proof.encode();
    append(b, pr);
    append(b, pedersen_commitment.bytes);
    append(b, vss_constant_commit.bytes);
    append(b, verifier_image_id);
    return b;
  }

  Digest statement_digest() const { return crypto::sha256(unsigned_body()); }

  Bytes encode() const {
    Bytes b = unsigned_body();
    append(b, ceremony_auth_sig);
    return b;
  }

  static constexpr std::size_t kUnsignedBytes =
      6 + 32 * 8 + 8 + 4 + 4 + 32 * 5 + 64;
  static constexpr std::size_t kEncodedBytes = kUnsignedBytes + direct::kMlDsaSigBytes;

  // Strict canonical decoder: rejects length overflow, trailing bytes, zero fields,
  // non-canonical Ristretto255 points/scalars, and identity points BEFORE expensive work!
  static CanonicalEnrollmentStatement decode(View in) {
    if (in.size() != kEncodedBytes || in[0] != 'S' || in[1] != 'O' || in[2] != 'V' ||
        in[3] != 'S' || in[4] != '2' || in[5] != kCanonicalEnrollmentSuiteVersion) {
      throw std::runtime_error("SOVS2 malformed canonical enrollment statement");
    }
    CanonicalEnrollmentStatement s{};
    s.version = in[5];
    Index off = 6;
    auto take32 = [&](Digest& d) {
      std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
    };
    auto take_nonid_pt = [&](RPoint& pt) {
      Element e{};
      std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, e.begin());
      off += 32;
      pt = RPoint::from_bytes(e);
      if (pt.is_identity()) throw std::runtime_error("SOVS2 identity Ristretto255 point rejected");
    };
    take32(s.account_id);
    take32(s.ordered_roster_digest);
    take32(s.committee_id);
    s.epoch = codec::read_u64(in, off);
    take32(s.ceremony_nonce);
    s.member_id = codec::read_u32(in, off);
    take32(s.device_enrollment_digest);
    take_nonid_pt(s.server_pin);
    take32(s.policy_digest);
    s.threshold = codec::read_u32(in, off);
    take32(s.vss_commit_list_digest);
    take_nonid_pt(s.blinded_element);
    take_nonid_pt(s.evaluated_element);
    Element c_raw{}, s_raw{};
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, c_raw.begin());
    off += 32;
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), 32, s_raw.begin());
    off += 32;
    s.dleq_proof = DleqProof{Scalar::from_canonical(c_raw), Scalar::from_canonical(s_raw)};
    take_nonid_pt(s.pedersen_commitment);
    take_nonid_pt(s.vss_constant_commit);
    take32(s.verifier_image_id);
    std::copy_n(in.begin() + static_cast<std::ptrdiff_t>(off), direct::kMlDsaSigBytes,
                s.ceremony_auth_sig.begin());
    off += direct::kMlDsaSigBytes;
    require(off == in.size());
    if (s.account_id == Digest{} || s.ordered_roster_digest == Digest{} ||
        s.committee_id == Digest{} || s.ceremony_nonce == Digest{} || s.member_id == 0 ||
        s.device_enrollment_digest == Digest{} || s.policy_digest == Digest{} || s.threshold < 2 ||
        s.vss_commit_list_digest == Digest{} || s.verifier_image_id == Digest{}) {
      throw std::runtime_error("SOVS2 missing required public binding field");
    }
    return s;
  }
};

// Plaintext witness for the SOVS2 pre-enrolled credential -> VOPRF -> Pedersen-VSS chain.
// NEVER transmitted to the ledger or verifier in operational mode!
struct CanonicalEnrollmentWitness {
  Bytes cred_secret;  // >= 32 B pre-enrolled guardian secret (NEVER ML-DSA signing seed!)
  Bytes cred_salt;    // 32 B pre-enrollment salt
  Scalar blind{};
  Scalar pedersen_blinding{};
  Scalar x_coord{};
  RPoint unblinded_element{};
  std::array<Byte, 64> oprf_output{};
};

// Research-only plaintext-witness relation checker for SOVS2 (NOT a ZK prover!).
// Verifies the COMPLETE chain including pre-enrolled credential opening!
inline bool verify_sovs2_synthetic_witness_relation(const CanonicalEnrollmentStatement& stmt,
                                                    const PreEnrolledCredential& pre_cred,
                                                    const std::vector<RPoint>& vss_commits,
                                                    const CanonicalEnrollmentWitness& wit,
                                                    std::string* reason_out = nullptr) {
  auto fail = [&](const char* r) {
    if (reason_out) *reason_out = r;
    return false;
  };
  if (stmt.version != kCanonicalEnrollmentSuiteVersion) return fail("wrong SOVS2 version");
  if (wit.cred_secret.size() < 32 || wit.cred_salt.size() != 32) {
    return fail("invalid pre-enrolled credential witness sizes");
  }
  if (wit.blind.is_zero()) return fail("zero OPRF blind scalar");
  if (pre_cred.member_id != stmt.member_id ||
      pre_cred.enrollment_record_digest() != stmt.device_enrollment_digest) {
    return fail("pre-enrolled credential record digest mismatch");
  }
  // 1. Pre-enrolled credential binding: witness MUST open the pre-enrolled H_cred!
  const Digest opened_hcred = compute_preenrolled_credential_commit(
      stmt.account_id, pre_cred.device_vk, wit.cred_salt, wit.cred_secret);
  if (opened_hcred != pre_cred.credential_commit) {
    return fail("witness does not open pre-enrolled guardian credential commitment");
  }
  // 2. Device ceremony authorization signature check (distinct from credential proof!)
  if (!crypto::VerificationKey::import_raw(pre_cred.device_vk)
           .verify(stmt.unsigned_body(), sovs2_ceremony_auth_domain(), stmt.ceremony_auth_sig)) {
    return fail("invalid device ceremony authorization signature");
  }
  // 3. Accepted VSS commitment vector binding
  if (vss_commits.empty() || compute_vss_commit_list_digest(vss_commits) != stmt.vss_commit_list_digest) {
    return fail("accepted VSS commitment list digest mismatch");
  }
  if (!(vss_commits[0] == stmt.vss_constant_commit) ||
      !(stmt.vss_constant_commit == stmt.pedersen_commitment)) {
    return fail("V_0 != vss_commits[0] or V_0 != C");
  }
  // 4. Exact RFC 9497 VOPRF(ristretto255, SHA-512) chain
  const Digest ctx_d = stmt.context_digest();
  const Bytes m = derive_sovs2_oprf_input(ctx_d, wit.cred_secret);
  if (!(hash_to_group(m).mul(wit.blind) == stmt.blinded_element)) {
    return fail("blinded_element != blind * HashToGroup(m)");
  }
  if (!verify_proof_single(stmt.server_pin, stmt.blinded_element, stmt.evaluated_element,
                           stmt.dleq_proof)) {
    return fail("RFC 9497 server DLEQ proof verification failed");
  }
  const RPoint expected_N = stmt.evaluated_element.mul(wit.blind.inv());
  if (!(expected_N == wit.unblinded_element)) return fail("unblinded element mismatch");
  const auto expected_out = finalize_voprf(m, expected_N);
  if (!crypto::ct_equal(expected_out, wit.oprf_output)) return fail("RFC 9497 Finalize mismatch");
  // 5. Frozen coordinate derivation & Pedersen commitment opening C = x*G + r*H == V_0
  const Scalar expected_x = derive_sovs2_vss_coordinate(expected_out, ctx_d, stmt.member_id);
  if (expected_x.is_zero() || !(expected_x == wit.x_coord)) {
    return fail("derived coordinate zero or mismatch");
  }
  if (!(pedersen_commit(wit.x_coord, wit.pedersen_blinding) == stmt.pedersen_commitment)) {
    return fail("Pedersen commitment opening mismatch");
  }
  return true;
}

// Proof envelope submitted to the ledger verifier (NEVER carries plaintext witness!).
struct EnrollmentProofEnvelope {
  Digest image_id{};
  Digest statement_digest{};
  Bytes proof_bytes;
  bool is_dev_or_mock_mode = false;
};

// Abstract ZK proof verifier interface for SOVS2.
class EnrollmentProofVerifier {
 public:
  virtual ~EnrollmentProofVerifier() = default;
  virtual bool verify(const CanonicalEnrollmentStatement& stmt,
                      const EnrollmentProofEnvelope& env, std::string* reason_out) const = 0;
};

// Pin one locally selected, measured image for the *whole* SOVS2 relation.
// Neither a stand-alone DLEQ nor an opening proof can implement this contract.
// There is deliberately no in-tree provider and no runtime fallback.
enum class RelationProfile : Byte { classical_full = 1, threshold_lattice_full = 2 };
class FullRelationProvider {
 public:
  virtual ~FullRelationProvider() = default;
  virtual RelationProfile profile() const noexcept = 0;
  virtual Digest image() const noexcept = 0;
  virtual bool verify_sovs2(View canonical_public_statement, View proof) const = 0;
};

class OperationalProofVerifier final : public EnrollmentProofVerifier {
  const RelationProfile profile_;
  const Digest image_;
  const FullRelationProvider* const provider_;
 public:
  OperationalProofVerifier(RelationProfile profile, Digest image,
                           const FullRelationProvider* provider = nullptr)
      : profile_(profile), image_(image), provider_(provider) {}
  bool verify(const CanonicalEnrollmentStatement& stmt, const EnrollmentProofEnvelope& env,
              std::string* reason) const override {
    try {
      if ((profile_ == RelationProfile::classical_full ||
           profile_ == RelationProfile::threshold_lattice_full) &&
          image_ != Digest{} && env.image_id == image_ && stmt.verifier_image_id == image_ &&
          !env.is_dev_or_mock_mode && !env.proof_bytes.empty() &&
          env.proof_bytes.size() <= 4*1024*1024 && env.statement_digest == stmt.statement_digest() &&
          provider_ && provider_->profile() == profile_ && provider_->image() == image_) {
        auto canonical = stmt.encode();
        (void)CanonicalEnrollmentStatement::decode(canonical);
        if (provider_->verify_sovs2(canonical, env.proof_bytes)) return true;
      }
    } catch (...) { /* An unavailable provider cannot authorize enrollment. */ }
    if (reason) *reason = "full SOVS2 relation unavailable or unverified";
    return false;
  }
};

// Default operational verifier: FAILS CLOSED unconditionally until a reviewed
// real ZK backend is audited and integrated! Rejects missing proofs, dev/mock
// flags, unknown image IDs, and all operational proofs.
class ClosedOperationalProofVerifier final : public EnrollmentProofVerifier {
  Digest pinned_image_id_{};

 public:
  explicit ClosedOperationalProofVerifier(Digest pinned_image_id)
      : pinned_image_id_(pinned_image_id) {}

  bool verify(const CanonicalEnrollmentStatement& stmt, const EnrollmentProofEnvelope& env,
              std::string* reason_out) const override {
    auto fail = [&](const char* r) {
      if (reason_out) *reason_out = r;
      return false;
    };
    if (env.is_dev_or_mock_mode) return fail("dev/mock-mode proof rejected at verifier boundary");
    if (env.proof_bytes.empty()) return fail("missing proof bytes rejected");
    if (env.image_id != pinned_image_id_ || stmt.verifier_image_id != pinned_image_id_) {
      return fail("unknown or mismatched verifier image_id");
    }
    if (env.statement_digest != stmt.statement_digest()) {
      return fail("proof envelope statement_digest mismatch");
    }
    return fail("no reviewed ZK prover/verifier backend installed; operational acceptance closed");
  }
};

// Section 4 Step 6: Atomic board-head enrollment ledger.
// Derives all expected ceremony parameters from its OWN authenticated state,
// runs cheap canonical/signature/DLEQ checks first, invokes the proof verifier
// (with ZERO plaintext witness passed to the ledger!), and atomically consumes
// ceremony_nonce + member_id + commitment uniqueness ONLY on full acceptance!
// Linkable public replay key for one registered member, independent of the
// verifier image and ceremony nonce. This is not an anonymous credential proof.
inline Digest enrollment_replay_key(const CanonicalEnrollmentStatement& stmt) {
  Bytes b{'S','E','R','K','1'};
  append(b, stmt.account_id);
  append(b, stmt.committee_id);
  append(b, stmt.ordered_roster_digest);
  codec::append_u64(b, stmt.epoch);
  codec::append_u32(b, static_cast<std::uint32_t>(stmt.member_id));
  append(b, stmt.device_enrollment_digest);
  return crypto::sha256(b);
}

class AtomicEnrollmentLedger {
  mutable std::mutex lock_;
  Digest account_id_{};
  Roster roster_;
  Digest ordered_roster_digest_{};
  Digest committee_id_{};
  std::uint64_t active_epoch_ = 0;
  Digest policy_digest_{};
  std::uint32_t threshold_ = 0;
  RPoint server_pin_{};
  Digest pinned_image_id_{};
  const EnrollmentProofVerifier& proof_verifier_;

  std::map<Index, PreEnrolledCredential> pre_enrolled_;
  std::set<Index> revoked_members_;
  std::set<Digest> replay_keys_;
  std::set<Digest> consumed_nonces_;
  std::set<Element> accepted_commitments_;  // prevents duplicate commitment in sibling packages!
  std::map<Index, Digest> accepted_statement_digests_;
  Digest board_head_digest_{};

  std::uint64_t revision_ = 0;
  Digest compute_head(const std::map<Index, Digest>& accepted) const {
    Bytes b{'S', 'E', 'B', 'H', '3'};
    append(b, account_id_);
    append(b, ordered_roster_digest_);
    append(b, committee_id_);
    codec::append_u64(b, active_epoch_);
    append(b, policy_digest_);
    codec::append_u32(b, threshold_);
    append(b, server_pin_.bytes);
    append(b, pinned_image_id_);
    codec::append_u32(b, static_cast<std::uint32_t>(pre_enrolled_.size()));
    for (const auto& [mid, cred] : pre_enrolled_) {
      codec::append_u32(b, static_cast<std::uint32_t>(mid));
      append(b, cred.enrollment_record_digest());
    }
    codec::append_u32(b, static_cast<std::uint32_t>(revoked_members_.size()));
    for (const auto mid : revoked_members_) codec::append_u32(b, static_cast<std::uint32_t>(mid));
    codec::append_u32(b, static_cast<std::uint32_t>(accepted.size()));
    for (const auto& [mid, sdig] : accepted) {
      codec::append_u32(b, static_cast<std::uint32_t>(mid));
      append(b, sdig);
    }
    return crypto::sha256(b);
  }

  void recompute_head() {
    ++revision_;  // Also detects a transient policy change followed by restoration.
    board_head_digest_ = compute_head(accepted_statement_digests_);
  }

 public:
  AtomicEnrollmentLedger(Digest account_id, Roster roster, Digest committee_id,
                         std::uint64_t epoch, Digest policy_digest, std::uint32_t threshold,
                         RPoint server_pin, Digest pinned_image_id,
                         const EnrollmentProofVerifier& verifier)
      : account_id_(account_id),
        roster_(std::move(roster)),
        ordered_roster_digest_(roster_.id()),
        committee_id_(committee_id),
        active_epoch_(epoch),
        policy_digest_(policy_digest),
        threshold_(threshold),
        server_pin_(server_pin),
        pinned_image_id_(pinned_image_id),
        proof_verifier_(verifier) {
    require(account_id_ != Digest{} && committee_id_ != Digest{} && policy_digest_ != Digest{} &&
            threshold_ >= 2 && threshold_ <= roster_.size() && !server_pin_.is_identity() && pinned_image_id_ != Digest{});
    recompute_head();
  }

  void register_pre_enrolled(const PreEnrolledCredential& cred) {
    std::lock_guard guard(lock_);
    require(cred.member_id >= 1 && cred.member_id <= roster_.size() &&
            cred.device_vk == roster_.key(cred.member_id) &&
            cred.credential_commit != Digest{});
    require(pre_enrolled_.emplace(cred.member_id, cred).second);
    recompute_head();
  }

  void revoke_member(Index member_id) {
    std::lock_guard guard(lock_);
    require(member_id >= 1 && member_id <= roster_.size());
    if (revoked_members_.insert(member_id).second) recompute_head();
  }
  void advance_epoch(std::uint64_t next_epoch) {
    std::lock_guard guard(lock_);
    require(next_epoch > active_epoch_);
    active_epoch_ = next_epoch;
    recompute_head();
  }
  void update_policy(Digest new_policy) {
    std::lock_guard guard(lock_);
    require(new_policy != Digest{} && new_policy != policy_digest_);
    policy_digest_ = new_policy;
    recompute_head();
  }

  Digest board_head_digest() const { std::lock_guard guard(lock_); return board_head_digest_; }
  std::size_t accepted_count() const { std::lock_guard guard(lock_); return accepted_statement_digests_.size(); }
  std::optional<Digest> committed_statement_for(Index member_id) const {
    std::lock_guard guard(lock_);
    auto it = accepted_statement_digests_.find(member_id);
    if (it == accepted_statement_digests_.end()) return std::nullopt;
    return it->second;
  }

  // Atomic submission: NEVER mutates ledger state on ANY failure!
  // Receives ZERO plaintext witness!
  bool submit_enrollment(View canonical_stmt_wire, const std::vector<RPoint>& vss_commits,
                         const EnrollmentProofEnvelope& proof_env,
                         std::string* reason_out = nullptr) {
    auto fail = [&](const char* r) {
      if (reason_out) *reason_out = r;
      return false;
    };
    CanonicalEnrollmentStatement stmt{};
    try {
      stmt = CanonicalEnrollmentStatement::decode(canonical_stmt_wire);
    } catch (const std::exception& e) {
      if (reason_out) *reason_out = e.what();
      return false;
    }

    std::unique_lock guard(lock_);
    const auto revision = revision_;
    const auto replay = enrollment_replay_key(stmt);
    // 1. Cheap authenticated ledger checks BEFORE expensive crypto / proof verification!
    if (stmt.account_id != account_id_ || stmt.ordered_roster_digest != ordered_roster_digest_ ||
        stmt.committee_id != committee_id_ || stmt.epoch != active_epoch_ ||
        stmt.policy_digest != policy_digest_ || stmt.threshold != threshold_ ||
        !(stmt.server_pin == server_pin_) || stmt.verifier_image_id != pinned_image_id_) {
      return fail("statement bindings do not match authenticated ledger state");
    }
    if (revoked_members_.contains(stmt.member_id)) return fail("revoked member rejected");
    if (accepted_statement_digests_.contains(stmt.member_id) || replay_keys_.contains(replay)) return fail("duplicate member enrollment rejected");
    if (consumed_nonces_.contains(stmt.ceremony_nonce)) return fail("replayed ceremony_nonce rejected");
    if (accepted_commitments_.contains(stmt.pedersen_commitment.bytes)) {
      return fail("duplicate commitment in sibling package rejected");
    }
    auto pit = pre_enrolled_.find(stmt.member_id);
    if (pit == pre_enrolled_.end() ||
        pit->second.enrollment_record_digest() != stmt.device_enrollment_digest) {
      return fail("member not pre-enrolled or device_enrollment_digest mismatch");
    }
    if (vss_commits.size() != threshold_ || vss_commits.size() > 64) return fail("invalid VSS commitment vector");
    if (!(vss_commits[0] == stmt.vss_constant_commit) ||
        !(stmt.vss_constant_commit == stmt.pedersen_commitment)) {
      return fail("VSS V_0 != C or V_0 != vss_commits[0]");
    }
    try {
      for (const auto& point : vss_commits)
        if (RPoint::from_bytes(point.bytes).is_identity()) return fail("identity VSS point");
      if (compute_vss_commit_list_digest(vss_commits) != stmt.vss_commit_list_digest) {
        return fail("VSS commitment list digest mismatch");
      }
    } catch (const std::exception& e) {
      if (reason_out) *reason_out = e.what();
      return false;
    }

    // 2. Verify device ML-DSA-65 ceremony authorization signature & RFC 9497 server DLEQ!
    if (!crypto::VerificationKey::import_raw(pit->second.device_vk)
             .verify(stmt.unsigned_body(), sovs2_ceremony_auth_domain(), stmt.ceremony_auth_sig)) {
      return fail("invalid device ceremony authorization signature");
    }
    if (!verify_proof_single(server_pin_, stmt.blinded_element, stmt.evaluated_element,
                             stmt.dleq_proof)) {
      return fail("invalid RFC 9497 server DLEQ proof");
    }

    // 3. Verify ZK proof envelope (fail-closed in operational mode!)
    if (proof_env.is_dev_or_mock_mode) return fail("dev/mock proof rejected");
    if (proof_env.proof_bytes.empty()) return fail("missing proof rejected");
    if (proof_env.image_id != pinned_image_id_) return fail("unknown verifier image_id rejected");
    if (proof_env.statement_digest != stmt.statement_digest()) {
      return fail("proof envelope statement_digest mismatch");
    }
    if (proof_env.proof_bytes.size() > 4 * 1024 * 1024) return fail("oversized proof");
    const auto statement_id = stmt.statement_digest();
    // Reentrant verifiers cannot hold up revocations. Fail on any interleaving,
    // including an intervening commit to a different slot or a policy ABA.
    guard.unlock();
    try {
      if (!proof_verifier_.verify(stmt, proof_env, reason_out)) return false;
    } catch (...) { return fail("proof verification unavailable"); }
    guard.lock();
    if (revision_ != revision) return fail("ledger changed during proof verification");

    // Finish all allocating operations before publishing any of the four changes.
    auto nonces = consumed_nonces_;
    auto keys = replay_keys_;
    auto commitments = accepted_commitments_;
    auto accepted = accepted_statement_digests_;
    nonces.insert(stmt.ceremony_nonce);
    keys.insert(replay);
    commitments.insert(stmt.pedersen_commitment.bytes);
    accepted.emplace(stmt.member_id, statement_id);
    const auto head = compute_head(accepted);
    consumed_nonces_.swap(nonces);
    replay_keys_.swap(keys);
    accepted_commitments_.swap(commitments);
    accepted_statement_digests_.swap(accepted);
    board_head_digest_ = head;
    ++revision_;
    return true;
  }
};

}  // namespace sealed::research::oprf_vss
