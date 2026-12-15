#pragma once
#include "private_enrollment.hpp"
#include "sealed/fs_atomic.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Module B1 & B2: Malicious-Secure Private Guardian Enrollment, Active Input
// Consistency Proofs (Pedersen-VSS in Ristretto255 scalar field F_l),
// Verifiable Pedersen-Committed MPC Multiplication with Identifiable Abort,
// Collaborative Public Tracing (ePrint 2026/181 & 2025/1980), Error-Tolerant
// Berlekamp-Welch Decoding over F_l, Post-Disclosure Credential Rotation, and
// Explicit Evidence Taxonomy.
//
// HONESTY NOTE (B4): All Ristretto255 group and scalar operations here are
// CLASSICAL (discrete-log assumption). ML-DSA-65 authenticates messages, but
// this research construction is NOT post-quantum secure. Never advertise it as PQ.
namespace sealed::research::malicious_cts {
using enroll::Element;
using enroll::Hash;

// Constant-time Ristretto255 scalar field F_l (l = 2^252 + 27742317777372353535851937790883648493).
struct Scalar {
  Element bytes{};

  Scalar() = default;
  static Scalar from_u64(std::uint64_t v) {
    Scalar s;
    for (Index i = 0; i < 8; ++i) s.bytes[i] = static_cast<Byte>((v >> (8 * i)) & 0xFF);
    return s;
  }
  static Scalar from_canonical(const Element& e) {
    Hash h{};
    std::copy(e.begin(), e.end(), h.begin());
    Element red{};
    crypto_core_ristretto255_scalar_reduce(red.data(), h.data());
    require(red == e);
    Scalar s;
    s.bytes = e;
    return s;
  }
  static Scalar from_hash(const Hash& h) {
    Scalar s;
    crypto_core_ristretto255_scalar_reduce(s.bytes.data(), h.data());
    return s;
  }
  static Scalar random_nonzero() {
    Scalar s;
    crypto_core_ristretto255_scalar_random(s.bytes.data());
    require(!s.is_zero());
    return s;
  }
  bool is_zero() const { return sodium_is_zero(bytes.data(), bytes.size()) == 1; }
  bool operator==(const Scalar& o) const {
    return sodium_memcmp(bytes.data(), o.bytes.data(), bytes.size()) == 0;
  }
  Scalar operator+(const Scalar& o) const {
    Scalar r;
    crypto_core_ristretto255_scalar_add(r.bytes.data(), bytes.data(), o.bytes.data());
    return r;
  }
  Scalar operator-(const Scalar& o) const {
    Scalar r;
    crypto_core_ristretto255_scalar_sub(r.bytes.data(), bytes.data(), o.bytes.data());
    return r;
  }
  Scalar operator*(const Scalar& o) const {
    Scalar r;
    crypto_core_ristretto255_scalar_mul(r.bytes.data(), bytes.data(), o.bytes.data());
    return r;
  }
  Scalar inv() const {
    require(!is_zero());
    Scalar r;
    require(crypto_core_ristretto255_scalar_invert(r.bytes.data(), bytes.data()) == 0);
    return r;
  }
  Scalar operator/(const Scalar& o) const { return (*this) * o.inv(); }
  Scalar neg() const {
    Scalar r;
    crypto_core_ristretto255_scalar_negate(r.bytes.data(), bytes.data());
    return r;
  }
};

// Ristretto255 group point supporting the identity element (all-zero encoding).
struct RPoint {
  Element bytes{};

  static RPoint identity() { return RPoint{}; }
  bool is_identity() const { return sodium_is_zero(bytes.data(), bytes.size()) == 1; }
  bool operator==(const RPoint& o) const {
    return sodium_memcmp(bytes.data(), o.bytes.data(), bytes.size()) == 0;
  }
  static RPoint from_bytes(const Element& e) {
    if (sodium_is_zero(e.data(), e.size()) == 1) return identity();
    require(crypto_core_ristretto255_is_valid_point(e.data()) == 1);
    RPoint p;
    p.bytes = e;
    return p;
  }
  static RPoint base_mul(const Scalar& s) {
    if (s.is_zero()) return identity();
    RPoint p;
    require(crypto_scalarmult_ristretto255_base(p.bytes.data(), s.bytes.data()) == 0);
    return p;
  }
  RPoint mul(const Scalar& s) const {
    if (s.is_zero() || is_identity()) return identity();
    RPoint p;
    require(crypto_scalarmult_ristretto255(p.bytes.data(), s.bytes.data(), bytes.data()) == 0);
    return p;
  }
  RPoint operator+(const RPoint& o) const {
    if (is_identity()) return o;
    if (o.is_identity()) return *this;
    RPoint r;
    require(crypto_core_ristretto255_add(r.bytes.data(), bytes.data(), o.bytes.data()) == 0);
    return r;
  }
  RPoint operator-(const RPoint& o) const {
    if (o.is_identity()) return *this;
    RPoint r;
    require(crypto_core_ristretto255_sub(r.bytes.data(), bytes.data(), o.bytes.data()) == 0);
    return r;
  }
};

inline RPoint pedersen_H() { return RPoint::from_bytes(enroll::H()); }
inline RPoint pedersen_commit(const Scalar& x, const Scalar& r) {
  return RPoint::base_mul(x) + pedersen_H().mul(r);
}

using SPoly = std::vector<Scalar>;
struct SPoint {
  Scalar x, y;
};
using SPoints = std::vector<SPoint>;

inline Scalar eval_spoly(const SPoly& p, const Scalar& x) {
  Scalar acc;
  for (auto it = p.rbegin(); it != p.rend(); ++it) acc = acc * x + *it;
  return acc;
}

inline RPoint eval_commit_poly(const std::vector<RPoint>& c, const Scalar& x) {
  RPoint acc = RPoint::identity();
  for (auto it = c.rbegin(); it != c.rend(); ++it) acc = acc.mul(x) + *it;
  return acc;
}

inline SPoly interpolate_scalar(const SPoints& pts) {
  require(!pts.empty() && pts.size() <= 65);
  SPoly res(pts.size());
  for (Index i = 0; i < pts.size(); ++i) {
    SPoly basis{Scalar::from_u64(1)};
    Scalar den = Scalar::from_u64(1);
    for (Index j = 0; j < pts.size(); ++j) if (j != i) {
      const auto& x = pts[j].x;
      den = den * (pts[i].x - x);
      basis.emplace_back();
      for (Index k = basis.size() - 1; k; --k) basis[k] = basis[k - 1] - x * basis[k];
      basis[0] = Scalar() - x * basis[0];
    }
    const auto scale = pts[i].y / den;
    for (Index k = 0; k < basis.size(); ++k) res[k] = res[k] + scale * basis[k];
  }
  return res;
}

// Ceremony binding covers account, committee/roster, epoch, policy digest,
// threshold, and pinned OPRF server key (B1).
//
// SECURITY BOUNDARY NOTE:
//   - A DLEQ proof validates the blinded OPRF server evaluation (RFC 9497 §3/§5).
//   - Matching V_{i,0} == C_i checks VSS-to-Pedersen consistency.
//   - NEITHER alone proves the committed scalar x_i came from the authenticated
//     OPRF output H(input || unblinded_eval) without an additional zero-knowledge
//     relation proof! `allow_unproven_oprf_to_vss_link` defaults to FALSE (fail
//     closed) until that reviewed ZK consistency relation is implemented.
struct EnrollmentBinding {
  Digest account_id{};
  Digest committee_id{};
  std::uint64_t epoch = 0;
  Digest policy_digest{};
  Index threshold = 0;
  Element server_pin{};
  bool allow_unproven_oprf_to_vss_link = false;

  Digest context_hash() const {
    enroll::point(server_pin);
    require(account_id != Digest{} && committee_id != Digest{} && policy_digest != Digest{} &&
            threshold >= 2);
    Bytes b{'M', 'C', 'E', '1'};
    append(b, account_id);
    append(b, committee_id);
    codec::append_u64(b, epoch);
    append(b, policy_digest);
    codec::append_u64(b, threshold);
    append(b, server_pin);
    return crypto::sha256(b);
  }
};

enum class AbortKind : Byte {
  vss_commit_mismatch = 1,
  vss_share_bad = 2,
  mul_proof_bad = 3,
  wire_opening_bad = 4,
  collab_cred_bad = 5
};

// Publicly verifiable, SIGNED Identifiable Abort record naming the exact
// cheating party. NEVER carries empty evidence and NEVER publishes reusable
// secret share coordinates in complaint evidence!
struct IdentifiableAbort {
  AbortKind kind = AbortKind::vss_commit_mismatch;
  Digest ceremony_ctx{};
  Index accused_member = 0;
  std::string reason;
  std::string domain_tag;
  Bytes signed_statement;     // offending public transcript / digest (NEVER reusable secret shares!)
  Signature accused_signature{};
};

inline bool verify_abort_evidence(const Roster& roster, const Digest& expected_ctx,
                                  const IdentifiableAbort& ab) {
  if (ab.ceremony_ctx != expected_ctx || ab.accused_member < 1 ||
      ab.accused_member > roster.size() || ab.signed_statement.empty() ||
      ab.domain_tag.empty()) {
    return false;
  }
  const char* expected_tag = nullptr;
  switch (ab.kind) {
    case AbortKind::vss_commit_mismatch: expected_tag = "sealed.mcts.vss-commit.v1"; break;
    case AbortKind::vss_share_bad: expected_tag = "sealed.mcts.vss-share-claim.v1"; break;
    case AbortKind::mul_proof_bad: expected_tag = "sealed.mcts.mul-claim.v1"; break;
    case AbortKind::wire_opening_bad: expected_tag = "sealed.mcts.open-claim.v1"; break;
    case AbortKind::collab_cred_bad: expected_tag = "sealed.mcts.collab-claim.v1"; break;
    default: return false;
  }
  if (ab.domain_tag != expected_tag) return false;
  return crypto::VerificationKey::import_raw(roster.key(ab.accused_member))
      .verify(ab.signed_statement,
              View(reinterpret_cast<const Byte*>(ab.domain_tag.data()), ab.domain_tag.size()),
              ab.accused_signature);
}

// Explicit Evidence Taxonomy (B2, ePrint 2025/1980 & 2026/181):
// Never conflate mathematical share leakage, oracle probing, signed recovery
// votes, and unauthorized decryption accountability.
enum class EvidenceKind : Byte {
  leaked_share_preimage = 1,       // Public proof of knowledge of (x_i, d_i) matching board id_i
  oracle_trace_evidence = 2,       // Derived from probing a reconstruction box (requires box access)
  signed_recovery_participation = 3, // ML-DSA signature over SGR1 recovery challenge
  decryption_accountability_unavailable = 4  // Plaintext bytes alone cannot identify authorized coalition
};

struct TypedTraceEvidence {
  EvidenceKind kind = EvidenceKind::oracle_trace_evidence;
  Digest ceremony_context{};
  Index member = 0;
  Scalar x;
  Scalar d;
  bool coalition_identifiable_from_reconstructed_bytes_alone = false;  // Always false by theorem
};

// Pedersen-VSS input sharing proving active consistency with the guardian's
// signed OPRF enrollment commitment C_i: V_{i,0} MUST equal C_i!
struct InputVssCommit {
  Digest ceremony_ctx{};
  Index member = 0;
  std::vector<RPoint> poly_commits;  // length == t + 1; poly_commits[0] == C_member!
  Signature signature;

  Bytes body() const {
    Bytes b{'I', 'V', 'C', '1'};
    append(b, ceremony_ctx);
    codec::append_u32(b, static_cast<std::uint32_t>(member));
    codec::append_u32(b, static_cast<std::uint32_t>(poly_commits.size()));
    for (const auto& pt : poly_commits) append(b, pt.bytes);
    return b;
  }
  Digest digest() const { return crypto::sha256(body()); }
};
inline auto vss_commit_tag() { return label("sealed.mcts.vss-commit.v1"); }

struct InputVssShare {
  Digest ceremony_ctx{};
  Digest commit_digest{};
  Index dealer = 0;
  Index recipient = 0;
  Scalar val_share;
  Scalar blind_share;
  Signature signature;

  Bytes body() const {
    Bytes b{'I', 'V', 'S', '1'};
    append(b, ceremony_ctx);
    append(b, commit_digest);
    codec::append_u32(b, static_cast<std::uint32_t>(dealer));
    codec::append_u32(b, static_cast<std::uint32_t>(recipient));
    append(b, val_share.bytes);
    append(b, blind_share.bytes);
    return b;
  }
};
inline auto vss_share_tag() { return label("sealed.mcts.vss-share.v1"); }

inline bool verify_vss_commit(const Roster& r, const Digest& ctx, Index t,
                              const Element& enrolled_C, const InputVssCommit& c) {
  if (c.ceremony_ctx != ctx || c.poly_commits.size() != t + 1) return false;
  if (c.member < 1 || c.member > r.size()) return false;
  // ACTIVE INPUT CONSISTENCY CHECK: V_{i,0} MUST equal the OPRF Pedersen commitment C_i!
  if (!(c.poly_commits[0] == RPoint::from_bytes(enrolled_C))) return false;
  return crypto::VerificationKey::import_raw(r.key(c.member))
      .verify(c.body(), vss_commit_tag(), c.signature);
}

inline bool verify_vss_share(const Roster& r, const Digest& ctx, const InputVssCommit& c,
                             const InputVssShare& s) {
  if (s.ceremony_ctx != ctx || s.commit_digest != c.digest() || s.dealer != c.member) return false;
  if (s.recipient < 1 || s.recipient > r.size()) return false;
  if (!crypto::VerificationKey::import_raw(r.key(s.dealer))
           .verify(s.body(), vss_share_tag(), s.signature))
    return false;
  return pedersen_commit(s.val_share, s.blind_share) ==
         eval_commit_poly(c.poly_commits, Scalar::from_u64(s.recipient));
}

// Pedersen Multiplication-Consistency Sigma Proof:
// Proves knowledge of (alpha=b_j, beta=r_{b,j}, gamma=rho_j - lambda_j*b_j*r_{a,j})
// such that:
//   B_j = alpha*G + beta*H
//   P_j = alpha*(lambda_j * A_j) + gamma*H
// Guarantees party j's reshared product constant equals lambda_j * a_j * b_j!
struct MulConsistencyProof {
  RPoint T1, T2;
  Scalar z_alpha, z_beta, z_gamma;
};

inline Scalar mul_challenge(const Digest& ctx, Index party, const RPoint& A_scaled,
                            const RPoint& B, const RPoint& P, const RPoint& T1, const RPoint& T2) {
  Bytes b;
  append(b, label("sealed.mcts.mul-proof.v1"));
  append(b, ctx);
  codec::append_u32(b, static_cast<std::uint32_t>(party));
  for (const auto& pt : {A_scaled, B, P, T1, T2}) append(b, pt.bytes);
  return Scalar::from_hash(enroll::sha(b));
}

inline MulConsistencyProof prove_mul_consistency(const Digest& ctx, Index party,
                                                 const Scalar& lambda, const RPoint& A,
                                                 const Scalar& r_a, const Scalar& b,
                                                 const Scalar& r_b, const Scalar& rho_p,
                                                 const RPoint& B, const RPoint& P) {
  const auto A_scaled = A.mul(lambda);
  const auto alpha = b;
  const auto beta = r_b;
  const auto gamma = rho_p - (lambda * b * r_a);
  const auto wa = Scalar::random_nonzero();
  const auto wb = Scalar::random_nonzero();
  const auto wg = Scalar::random_nonzero();
  const auto T1 = RPoint::base_mul(wa) + pedersen_H().mul(wb);
  const auto T2 = A_scaled.mul(wa) + pedersen_H().mul(wg);
  const auto e = mul_challenge(ctx, party, A_scaled, B, P, T1, T2);
  return {T1, T2, wa + e * alpha, wb + e * beta, wg + e * gamma};
}

inline bool verify_mul_consistency(const Digest& ctx, Index party, const Scalar& lambda,
                                   const RPoint& A, const RPoint& B, const RPoint& P,
                                   const MulConsistencyProof& pf) {
  const auto A_scaled = A.mul(lambda);
  const auto e = mul_challenge(ctx, party, A_scaled, B, P, pf.T1, pf.T2);
  const bool eq1 = (RPoint::base_mul(pf.z_alpha) + pedersen_H().mul(pf.z_beta)) == (pf.T1 + B.mul(e));
  const bool eq2 = (A_scaled.mul(pf.z_alpha) + pedersen_H().mul(pf.z_gamma)) == (pf.T2 + P.mul(e));
  return eq1 && eq2;
}

// Single-peer private share view (each peer holds ONLY its own (s, r) pair,
// separated from the central test wire).
struct PeerWireShare {
  Index member = 0;
  Scalar s;
  Scalar r;
};

// Verifiable Pedersen-committed secret wire (in-process test carrier; use
// PeerWireShare for per-peer isolation).
struct VerifiedWire {
  std::vector<Scalar> s;        // per-party value shares (each party owns ONLY s[j-1])
  std::vector<Scalar> r;        // per-party blinding shares (each party owns ONLY r[j-1])
  std::vector<RPoint> commits;  // public Pedersen commitments Com_j = s_j*G + r_j*H
  RPoint constant_commit;       // public Pedersen commitment to the underlying secret

  PeerWireShare share_for_peer(Index member) const {
    require(member >= 1 && member <= s.size());
    return {member, s[member - 1], r[member - 1]};
  }
};

// Malicious-secure Pedersen-VSS MPC Engine over F_l with Identifiable Abort.
class MaliciousMpc {
  const Digest ctx_;
  const Index n_, t_;
  std::vector<Scalar> weights_;  // Lagrange weights at 0 for {1..n}
  std::optional<IdentifiableAbort> abort_;

  VerifiedWire share_value(const Scalar& val, const Scalar& blind,
                           std::vector<RPoint>* out_poly_commits = nullptr) const {
    SPoly pf{val}, pg{blind};
    for (Index d = 0; d < t_; ++d) {
      pf.push_back(Scalar::random_nonzero());
      pg.push_back(Scalar::random_nonzero());
    }
    std::vector<RPoint> pc;
    pc.reserve(t_ + 1);
    for (Index d = 0; d <= t_; ++d) pc.push_back(pedersen_commit(pf[d], pg[d]));
    VerifiedWire w;
    w.s.resize(n_);
    w.r.resize(n_);
    w.commits.resize(n_);
    w.constant_commit = pc[0];
    for (Index j = 1; j <= n_; ++j) {
      const auto x = Scalar::from_u64(j);
      w.s[j - 1] = eval_spoly(pf, x);
      w.r[j - 1] = eval_spoly(pg, x);
      w.commits[j - 1] = eval_commit_poly(pc, x);
      require(pedersen_commit(w.s[j - 1], w.r[j - 1]) == w.commits[j - 1]);
    }
    if (out_poly_commits) *out_poly_commits = std::move(pc);
    return w;
  }

 public:
  MaliciousMpc(Digest ctx, Index members, Index privacy) : ctx_(ctx), n_(members), t_(privacy) {
    require(t_ >= 1 && 2 * t_ < n_ && n_ <= 12);
    weights_.reserve(n_);
    for (Index i = 1; i <= n_; ++i) {
      Scalar w = Scalar::from_u64(1);
      const auto si = Scalar::from_u64(i);
      for (Index j = 1; j <= n_; ++j) if (i != j) {
        const auto sj = Scalar::from_u64(j);
        w = w * (sj / (sj - si));
      }
      weights_.push_back(w);
    }
  }

  const std::optional<IdentifiableAbort>& last_abort() const noexcept { return abort_; }

  // Share a public constant (blinding = 0 so every party verifies Com == val*G).
  VerifiedWire constant(const Scalar& val) const {
    VerifiedWire w;
    w.s.assign(n_, val);
    w.r.assign(n_, Scalar());
    w.constant_commit = RPoint::base_mul(val);
    w.commits.assign(n_, w.constant_commit);
    return w;
  }

  // Share a guardian's OPRF-committed private input (x_i, r_i) WITH active
  // Pedersen-VSS proof binding V_{i,0} == C_i!
  VerifiedWire verified_guardian_input(const Roster& roster, Index member, const Key& dev_key,
                                       const Element& enrolled_C, const Scalar& x,
                                       const Scalar& r_blind,
                                       Index corrupt_recipient = 0) {
    std::vector<RPoint> pc;
    auto w = share_value(x, r_blind, &pc);
    InputVssCommit cm{ctx_, member, pc, {}};
    cm.signature = dev_key.sign(cm.body(), vss_commit_tag());
    if (!verify_vss_commit(roster, ctx_, t_, enrolled_C, cm)) {
      abort_ = IdentifiableAbort{AbortKind::vss_commit_mismatch, ctx_, member,
                                 "VSS constant does not match enrolled Pedersen C_i",
                                 "sealed.mcts.vss-commit.v1", cm.body(), cm.signature};
      throw std::runtime_error("identifiable abort: input commitment mismatch");
    }
    const auto cdig = cm.digest();
    for (Index j = 1; j <= n_; ++j) {
      InputVssShare sh{ctx_, cdig, member, j, w.s[j - 1], w.r[j - 1], {}};
      if (corrupt_recipient && j == corrupt_recipient) sh.val_share = sh.val_share + Scalar::from_u64(1);
      sh.signature = dev_key.sign(sh.body(), vss_share_tag());
      if (!verify_vss_share(roster, ctx_, cm, sh)) {
        // Signed public complaint commits to the offending share digest WITHOUT
        // publishing reusable secret share coordinates!
        Bytes claim{'V', 'S', 'C', '1'};
        append(claim, ctx_);
        append(claim, cdig);
        codec::append_u32(claim, static_cast<std::uint32_t>(member));
        codec::append_u32(claim, static_cast<std::uint32_t>(j));
        append(claim, crypto::sha256(sh.body()));
        auto csig = dev_key.sign(claim, label("sealed.mcts.vss-share-claim.v1"));
        abort_ = IdentifiableAbort{AbortKind::vss_share_bad, ctx_, member,
                                   "VSS share inconsistent with signed commitment polynomial",
                                   "sealed.mcts.vss-share-claim.v1", std::move(claim), csig};
        throw std::runtime_error("identifiable abort: invalid VSS input share");
      }
    }
    return w;
  }

  // Jointly sample a uniformly random secret with zero single-party knowledge.
  VerifiedWire joint_random() const {
    VerifiedWire acc;
    acc.s.assign(n_, Scalar());
    acc.r.assign(n_, Scalar());
    acc.commits.assign(n_, RPoint::identity());
    acc.constant_commit = RPoint::identity();
    for (Index i = 0; i < n_; ++i) {
      auto part = share_value(Scalar::random_nonzero(), Scalar::random_nonzero());
      acc = add_wires(acc, part);
    }
    return acc;
  }

  VerifiedWire add_wires(const VerifiedWire& a, const VerifiedWire& b) const {
    require(a.s.size() == n_ && b.s.size() == n_);
    VerifiedWire out;
    out.s.resize(n_);
    out.r.resize(n_);
    out.commits.resize(n_);
    out.constant_commit = a.constant_commit + b.constant_commit;
    for (Index j = 0; j < n_; ++j) {
      out.s[j] = a.s[j] + b.s[j];
      out.r[j] = a.r[j] + b.r[j];
      out.commits[j] = a.commits[j] + b.commits[j];
    }
    return out;
  }

  VerifiedWire sub_wires(const VerifiedWire& a, const VerifiedWire& b) const {
    require(a.s.size() == n_ && b.s.size() == n_);
    VerifiedWire out;
    out.s.resize(n_);
    out.r.resize(n_);
    out.commits.resize(n_);
    out.constant_commit = a.constant_commit - b.constant_commit;
    for (Index j = 0; j < n_; ++j) {
      out.s[j] = a.s[j] - b.s[j];
      out.r[j] = a.r[j] - b.r[j];
      out.commits[j] = a.commits[j] - b.commits[j];
    }
    return out;
  }

  VerifiedWire scale_wire(const VerifiedWire& a, const Scalar& c) const {
    require(a.s.size() == n_);
    VerifiedWire out;
    out.s.resize(n_);
    out.r.resize(n_);
    out.commits.resize(n_);
    out.constant_commit = a.constant_commit.mul(c);
    for (Index j = 0; j < n_; ++j) {
      out.s[j] = a.s[j] * c;
      out.r[j] = a.r[j] * c;
      out.commits[j] = a.commits[j].mul(c);
    }
    return out;
  }

  // Malicious-secure multiplication with verifiable Pedersen-VSS degree
  // reduction AND per-party Sigma multiplication-consistency proof!
  // If `corrupt_party` (1-based) injects a wrong local product, the Sigma proof
  // catches them with signed IdentifiableAbort (when `signer_for_party` is given)!
  // Note: For full asynchronous distributed MPC preprocessing/online tradeoffs,
  // compare Dumbo-MPC (USENIX Security '25, Su & Yuan) before adding network costs.
  VerifiedWire multiply(const VerifiedWire& a, const VerifiedWire& b, Index corrupt_party = 0,
                        const std::function<Signature(Index, View, View)>& sign_fn = nullptr) {
    require(a.s.size() == n_ && b.s.size() == n_);
    VerifiedWire sum;
    sum.s.assign(n_, Scalar());
    sum.r.assign(n_, Scalar());
    sum.commits.assign(n_, RPoint::identity());
    sum.constant_commit = RPoint::identity();
    for (Index i = 1; i <= n_; ++i) {
      Scalar prod = weights_[i - 1] * a.s[i - 1] * b.s[i - 1];
      if (corrupt_party == i) prod = prod + Scalar::from_u64(1);
      const auto rho = Scalar::random_nonzero();
      std::vector<RPoint> pc;
      auto part = share_value(prod, rho, &pc);
      auto pf = prove_mul_consistency(ctx_, i, weights_[i - 1], a.commits[i - 1], a.r[i - 1],
                                      b.s[i - 1], b.r[i - 1], rho, b.commits[i - 1], pc[0]);
      if (!verify_mul_consistency(ctx_, i, weights_[i - 1], a.commits[i - 1], b.commits[i - 1],
                                  pc[0], pf)) {
        Bytes stmt{'M', 'P', 'C', '1'};
        append(stmt, ctx_);
        codec::append_u32(stmt, static_cast<std::uint32_t>(i));
        append(stmt, a.commits[i - 1].bytes);
        append(stmt, b.commits[i - 1].bytes);
        append(stmt, pc[0].bytes);
        append(stmt, pf.T1.bytes);
        append(stmt, pf.T2.bytes);
        Signature sig{};
        if (sign_fn) sig = sign_fn(i, stmt, label("sealed.mcts.mul-claim.v1"));
        abort_ = IdentifiableAbort{AbortKind::mul_proof_bad, ctx_, i,
                                   "malicious MPC multiplication proof rejected",
                                   "sealed.mcts.mul-claim.v1", std::move(stmt), sig};
        throw std::runtime_error("identifiable abort: invalid multiplication proof");
      }
      sum = add_wires(sum, part);
    }
    return sum;
  }

  // Verifiably open a wire: every party checks each peer's opening against
  // its public Pedersen commitment Com_j, catching any cheating opener!
  Scalar open_verified(const VerifiedWire& w, Index corrupt_opener = 0,
                       const std::function<Signature(Index, View, View)>& sign_fn = nullptr) {
    require(w.s.size() == n_);
    Scalar val_sum, blind_sum;
    for (Index j = 1; j <= n_; ++j) {
      Scalar sj = w.s[j - 1];
      if (corrupt_opener == j) sj = sj + Scalar::from_u64(1);
      if (!(pedersen_commit(sj, w.r[j - 1]) == w.commits[j - 1])) {
        // Signed public complaint commits to the digest of the bad opening + Com_j
        // (NEVER exposes the underlying blinding or honest shares!).
        Bytes stmt{'W', 'O', 'P', '1'};
        append(stmt, ctx_);
        codec::append_u32(stmt, static_cast<std::uint32_t>(j));
        append(stmt, w.commits[j - 1].bytes);
        append(stmt, crypto::sha256(sj.bytes));
        Signature sig{};
        if (sign_fn) sig = sign_fn(j, stmt, label("sealed.mcts.open-claim.v1"));
        abort_ = IdentifiableAbort{AbortKind::wire_opening_bad, ctx_, j,
                                   "corrupted share opening failed Pedersen verification",
                                   "sealed.mcts.open-claim.v1", std::move(stmt), sig};
        throw std::runtime_error("identifiable abort: bad wire opening");
      }
      val_sum = val_sum + weights_[j - 1] * sj;
      blind_sum = blind_sum + weights_[j - 1] * w.r[j - 1];
    }
    require(pedersen_commit(val_sum, blind_sum) == w.constant_commit);
    return val_sum;
  }

  Scalar eval_poly_verified(const std::vector<VerifiedWire>& p, const VerifiedWire& x) {
    require(!p.empty());
    auto y = p.back();
    for (Index i = p.size() - 1; i; --i) y = add_wires(multiply(y, x), p[i - 1]);
    return open_verified(y);
  }
};

// Domain-separated scalar image u = H(domain, x) in F_l \ {0}.
inline Scalar scalar_image(const Digest& domain, const Scalar& x) {
  Bytes b;
  append(b, label("sealed.mcts.image.v1"));
  append(b, domain);
  append(b, x.bytes);
  auto u = Scalar::from_hash(enroll::sha(b));
  require(!u.is_zero());
  return u;
}

using CredId = std::array<Byte, 48>;
inline CredId cred_id(const Digest& domain, const Scalar& u, const Scalar& d) {
  Bytes b;
  append(b, label("sealed.mcts.cred-id.v1"));
  append(b, domain);
  append(b, u.bytes);
  append(b, d.bytes);
  return crypto::sha384(b);
}

// Berlekamp-Welch unique decoding + Cantor-Zassenhaus root finding over F_l!
inline void trim_s(SPoly& a) { while (!a.empty() && a.back().is_zero()) a.pop_back(); }
inline SPoly monic_s(SPoly a) {
  trim_s(a);
  require(!a.empty());
  const auto inv = a.back().inv();
  for (auto& c : a) c = c * inv;
  return a;
}
inline SPoly reduce_s(SPoly a, const SPoly& b, SPoly* quot = nullptr) {
  require(!b.empty() && b.back() == Scalar::from_u64(1));
  if (quot) quot->assign(a.size() < b.size() ? 0 : a.size() - b.size() + 1, Scalar());
  while (a.size() >= b.size()) {
    const auto k = a.size() - b.size();
    const auto v = a.back();
    if (quot) (*quot)[k] = v;
    for (Index i = 0; i < b.size(); ++i) a[k + i] = a[k + i] - v * b[i];
    trim_s(a);
  }
  return a;
}
inline SPoly mul_mod_s(const SPoly& a, const SPoly& b, const SPoly& mod) {
  if (a.empty() || b.empty()) return {};
  SPoly c(a.size() + b.size() - 1);
  for (Index i = 0; i < a.size(); ++i)
    for (Index j = 0; j < b.size(); ++j) c[i + j] = c[i + j] + a[i] * b[j];
  return reduce_s(std::move(c), mod);
}

// Compute (base^exp mod p) where exp = (l - 1)/2 in little-endian bytes:
// l   = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
// l-1 = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ec
// (l-1)/2 = 0x080000000000000000000000000000000a6f7cef517bce6b2c09318d2e7ae9f6
inline void split_roots_s(const SPoly& p, std::vector<Scalar>& roots) {
  require(p.size() >= 2 && p.size() <= 11 && p.back() == Scalar::from_u64(1));
  if (p.size() == 2) {
    roots.push_back(p[0].neg());
    return;
  }
  // (l - 1)/2 in big-endian bytes (32 bytes):
  static constexpr std::array<Byte, 32> half_l_minus_1 = {
      0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x0a, 0x6f, 0x7c, 0xef, 0x51, 0x7b, 0xce, 0x6b,
      0x2c, 0x09, 0x31, 0x8d, 0x2e, 0x7a, 0xe9, 0xf6};
  for (int tries = 0; tries < 48; ++tries) {
    SPoly base{Scalar::random_nonzero(), Scalar::from_u64(1)};
    SPoly a{Scalar::from_u64(1)};
    for (Byte byte : half_l_minus_1) {
      for (int bit = 7; bit >= 0; --bit) {
        a = mul_mod_s(a, a, p);
        if ((byte >> bit) & 1) a = mul_mod_s(a, base, p);
      }
    }
    if (a.empty()) continue;
    a[0] = a[0] - Scalar::from_u64(1);
    trim_s(a);
    SPoly d = p;
    while (!a.empty()) {
      auto m = monic_s(std::move(a));
      a = reduce_s(std::move(d), m);
      d = std::move(m);
    }
    if (d.size() == 1 || d.size() == p.size()) continue;
    SPoly other;
    require(reduce_s(p, d, &other).empty());
    split_roots_s(d, roots);
    split_roots_s(other, roots);
    return;
  }
  throw std::runtime_error("no distinct linear factorization over F_l");
}

struct SSample {
  Scalar x, z;
};

inline SPoly bw_decode_s(const std::vector<SSample>& s, Index f, Index errors) {
  require(f && f <= 10 && s.size() <= 64 && errors <= 8 && s.size() > f + 2 * errors);
  for (Index e = 0; e <= errors; ++e) {
    const Index q = f + e + 1, cols = q + e;
    std::vector<SPoly> a(s.size(), SPoly(cols + 1));
    for (Index i = 0; i < s.size(); ++i) {
      Scalar pw = Scalar::from_u64(1);
      for (Index j = 0; j < q; ++j) {
        a[i][j] = pw;
        if (j <= e) a[i][q + j] = (j == e ? s[i].z : s[i].z.neg()) * pw;
        pw = pw * s[i].x;
      }
    }
    bool full = true;
    for (Index j = 0; j < cols; ++j) {
      Index k = j;
      while (k < a.size() && a[k][j].is_zero()) ++k;
      if (k == a.size()) { full = false; break; }
      std::swap(a[j], a[k]);
      const auto inv = a[j][j].inv();
      for (Index c = j; c <= cols; ++c) a[j][c] = a[j][c] * inv;
      for (Index i = 0; i < a.size(); ++i) if (i != j) {
        const auto v = a[i][j];
        for (Index c = j; c <= cols; ++c) a[i][c] = a[i][c] - v * a[j][c];
      }
    }
    if (!full) continue;
    SPoly num, loc, g;
    for (Index j = 0; j < cols; ++j) (j < q ? num : loc).push_back(a[j].back());
    loc.push_back(Scalar::from_u64(1));
    if (!reduce_s(num, loc, &g).empty()) continue;
    trim_s(g);
    if (g.size() != f + 1 || !(g[0] == Scalar::from_u64(1))) continue;
    Index bad = 0;
    for (const auto& pt : s) if (!(eval_spoly(g, pt.x) == pt.z)) ++bad;
    if (bad <= e) return g;
  }
  throw std::runtime_error("no unique normalized trace over F_l");
}

// Complete Malicious-Secure Private Enrollment & Collaborative Tracing Ceremony
// over F_l with Post-Disclosure Credential Rotation!
struct BoardEntry {
  Index member = 0;
  enroll::Commitment commitment;
  CredId id{};
  Signature signature;
};

struct PublicBoard {
  EnrollmentBinding binding;
  Index members = 0;
  SPoints auxiliary;
  Scalar d0;
  std::vector<BoardEntry> entries;

  Digest domain() const {
    Bytes b{'M', 'C', 'B', '1'};
    append(b, binding.context_hash());
    codec::append_u32(b, static_cast<std::uint32_t>(members));
    codec::append_u32(b, static_cast<std::uint32_t>(auxiliary.size()));
    for (const auto& pt : auxiliary) {
      append(b, pt.x.bytes);
      append(b, pt.y.bytes);
    }
    append(b, d0.bytes);
    return crypto::sha256(b);
  }
};

struct GuardianState {
  Index member = 0;
  SPoint share;       // (x_i, P(x_i)) — owned ONLY by guardian i!
  Scalar u_i;         // H(domain, x_i)
  Scalar d_i;         // Q(u_i) — tracing credential owned ONLY by guardian i!
};

enum class CeremonyStatus : Byte { active = 1, retired_after_disclosure = 2 };

class GuardianNode {
  const Roster roster_;
  const EnrollmentBinding binding_;
  const Index me_;
  Element input_{}, blind_{};
  Scalar x_, r_;
  bool enrolled_ = false;
  Digest ctx_;

 public:
  // GuardianNode derives its OPRF input from an explicitly provided, domain-bound
  // `guardian_secret` (>= 32 B) — NEVER exports operational ML-DSA signing seeds!
  GuardianNode(Roster roster, EnrollmentBinding binding, Index me, const Key& dev_key,
               View guardian_secret)
      : roster_(std::move(roster)), binding_(std::move(binding)), me_(me),
        ctx_(binding_.context_hash()) {
    require(roster_.key(me_) == dev_key.export_public() && guardian_secret.size() >= 32);
    auto secret =
        crypto::hkdf_sha384(guardian_secret, ctx_, label("sealed.mcts.guardian-input.v2"), 32);
    std::copy_n(secret.view().begin(), 32, input_.begin());
    blind_ = enroll::random();
  }
  GuardianNode(const GuardianNode&) = delete;
  ~GuardianNode() {
    sodium_memzero(input_.data(), input_.size());
    sodium_memzero(blind_.data(), blind_.size());
    sodium_memzero(x_.bytes.data(), x_.bytes.size());
    sodium_memzero(r_.bytes.data(), r_.bytes.size());
  }

  enroll::Request oprf_request() const {
    return {ctx_, enroll::mul(blind_, enroll::hash_to_group(input_))};
  }

  enroll::Commitment complete_oprf(const enroll::Reply& reply, const Key& dev_key) {
    require(!std::exchange(enrolled_, true));
    const auto req = oprf_request();
    const auto e = enroll::hash_scalar("sealed.oprf.dleq.v1", ctx_,
                                       {binding_.server_pin, req.blinded, reply.evaluated, reply.a,
                                        reply.b});
    require(enroll::base(reply.z) == enroll::add(reply.a, enroll::mul(e, binding_.server_pin)) &&
            enroll::mul(reply.z, req.blinded) == enroll::add(reply.b, enroll::mul(e, reply.evaluated)));
    x_ = Scalar::from_hash(enroll::finalize(input_, blind_, reply.evaluated));
    require(!x_.is_zero());
    sodium_memzero(blind_.data(), blind_.size());
    r_ = Scalar::random_nonzero();
    const auto a = enroll::random(), b = enroll::random();
    const auto C = pedersen_commit(x_, r_).bytes;
    const auto T = enroll::pedersen(a, b);
    const auto id = enroll::binding(roster_, me_, binding_.threshold, binding_.server_pin);
    const auto c = enroll::hash_scalar("sealed.enroll.open.v1", id, {C, T});
    enroll::Commitment out{me_, C, T, enroll::response(a, c, x_.bytes),
                           enroll::response(b, c, r_.bytes), {}};
    out.signature = dev_key.sign(enroll::statement(id, out), enroll::tag());
    return out;
  }

  // Only enters the guardian's own Pedersen-VSS sharing into the malicious MPC!
  // Fails closed unless the caller explicitly acknowledged the missing ZK
  // OPRF-to-VSS consistency proof via `binding_.allow_unproven_oprf_to_vss_link`.
  VerifiedWire share_into_mpc(MaliciousMpc& mpc, const Key& dev_key, const enroll::Commitment& cm,
                              Index corrupt_recipient = 0) const {
    require(enrolled_ && cm.member == me_ && binding_.allow_unproven_oprf_to_vss_link);
    return mpc.verified_guardian_input(roster_, me_, dev_key, cm.C, x_, r_, corrupt_recipient);
  }

  // Local access to guardian's own x_ only for local evaluation storage.
  Scalar local_x() const { require(enrolled_); return x_; }
};

// Persistent post-disclosure board retirement registry shared across restarts
// and independent public verifiers (prevents replaying a retired board!).
class RetirementRegistry {
  std::filesystem::path path_;
  std::set<Digest> retired_;

  void load() {
    if (!std::filesystem::exists(path_)) return;
    std::ifstream in(path_, std::ios::binary);
    require(bool(in));
    Bytes b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    require(b.size() >= 8 && crypto::ct_equal(View(b).first(4), label("MCR1")));
    Index off = 4;
    const auto cnt = codec::read_u32(b, off);
    require(off + cnt * 32 == b.size());
    for (Index i = 0; i < cnt; ++i) {
      Digest d{};
      std::copy_n(b.begin() + static_cast<std::ptrdiff_t>(off), 32, d.begin());
      off += 32;
      retired_.insert(d);
    }
  }

  void persist() const {
    Bytes b{'M', 'C', 'R', '1'};
    codec::append_u32(b, static_cast<std::uint32_t>(retired_.size()));
    for (const auto& d : retired_) append(b, d);
    fs_atomic::write_file_atomic(path_, b);
  }

 public:
  explicit RetirementRegistry(std::filesystem::path path) : path_(std::move(path)) {
    std::filesystem::create_directories(path_.parent_path());
    load();
  }
  bool is_retired(const Digest& board_domain) const { return retired_.contains(board_domain); }
  void retire(const Digest& board_domain) {
    if (retired_.insert(board_domain).second) persist();
  }
};

// Publicly verifiable registry enforcing non-imputability, collaborative tracing
// with signed identifiable abort, error-tolerant Berlekamp-Welch decoding, and
// persistent post-disclosure retirement across independent verifiers & restarts!
class PublicTracer {
  const PublicBoard board_;
  const Roster roster_;
  const Digest dom_;
  std::map<CredId, Index> cred_map_;
  CeremonyStatus status_ = CeremonyStatus::active;
  RetirementRegistry* registry_ = nullptr;

  static Scalar norm_prod(const SPoints& known, const Scalar& x) {
    Scalar h = Scalar::from_u64(1);
    for (const auto& pt : known) h = h * ((pt.x - x) / pt.x);
    return h;
  }

 public:
  PublicTracer(PublicBoard b, Roster r, RetirementRegistry* registry = nullptr)
      : board_(std::move(b)), roster_(std::move(r)), dom_(board_.domain()), registry_(registry) {
    require(board_.members == roster_.size() && board_.entries.size() == roster_.size() &&
            board_.binding.threshold >= 2 && board_.binding.threshold <= roster_.size() &&
            board_.auxiliary.size() == roster_.size() + 1 - board_.binding.threshold);
    std::set<Element> seen_C;
    for (Index i = 1; i <= roster_.size(); ++i) {
      const auto& ent = board_.entries[i - 1];
      require(ent.member == i && ent.commitment.member == i);
      enroll::verify(roster_, board_.binding.threshold, board_.binding.server_pin, ent.commitment);
      require(seen_C.insert(ent.commitment.C).second && cred_map_.emplace(ent.id, i).second);
      Bytes reg;
      append(reg, dom_);
      append(reg, ent.commitment.C);
      append(reg, ent.id);
      require(crypto::VerificationKey::import_raw(roster_.key(i))
                  .verify(reg, label("sealed.mcts.board-reg.v1"), ent.signature));
    }
    if (registry_ && registry_->is_retired(dom_)) {
      status_ = CeremonyStatus::retired_after_disclosure;
    }
  }

  CeremonyStatus status() const noexcept { return status_; }
  const PublicBoard& board() const noexcept { return board_; }

  // Publicly verify a trace proof WITHOUT any secret key, owner key, or q(X).
  void verify_proof(const std::vector<TypedTraceEvidence>& proof) const {
    require(!proof.empty() && proof.size() < board_.binding.threshold);
    Index prev = 0;
    for (const auto& item : proof) {
      require((item.kind == EvidenceKind::leaked_share_preimage ||
               item.kind == EvidenceKind::oracle_trace_evidence) &&
              item.ceremony_context == dom_ && item.member > prev && !item.x.is_zero() &&
              !item.coalition_identifiable_from_reconstructed_bytes_alone);
      const auto cid = cred_id(dom_, scalar_image(dom_, item.x), item.d);
      require(cred_map_.at(cid) == item.member);
      prev = item.member;
    }
  }

  // Collaborative tracing requiring k verified guardian credentials.
  // Rejects forged/duplicate collaborator credentials with identifiable blame,
  // tolerates up to `errors` corrupted oracle responses, and retires the
  // ceremony upon disclosure so leaked reusable coordinates cannot be reused!
  using SOracle = std::function<Scalar(const SPoints&)>;
  std::vector<TypedTraceEvidence> collaborative_trace(
      const std::vector<GuardianState>& collaborators, Index hidden_f, Index errors,
      const SOracle& box, std::optional<IdentifiableAbort>* blame = nullptr,
      const std::function<Signature(Index, View, View)>& sign_fn = nullptr) {
    if (registry_ && registry_->is_retired(dom_)) {
      status_ = CeremonyStatus::retired_after_disclosure;
    }
    require(status_ == CeremonyStatus::active);
    const auto k = board_.binding.threshold;
    require(collaborators.size() == k && hidden_f >= 1 && hidden_f < k && errors <= 8);

    SPoints q_samples{{Scalar(), board_.d0}};
    std::set<Index> seen;
    for (const auto& col : collaborators) {
      const auto cid = cred_id(dom_, col.u_i, col.d_i);
      auto it = cred_map_.find(cid);
      if (col.u_i.is_zero() || !seen.insert(col.member).second || it == cred_map_.end() ||
          it->second != col.member) {
        if (blame) {
          Bytes stmt{'C', 'O', 'L', '1'};
          append(stmt, dom_);
          codec::append_u32(stmt, static_cast<std::uint32_t>(col.member));
          append(stmt, cid);
          Signature sig{};
          if (sign_fn) sig = sign_fn(col.member, stmt, label("sealed.mcts.collab-claim.v1"));
          *blame = IdentifiableAbort{AbortKind::collab_cred_bad, dom_, col.member,
                                     "forged or duplicate collaborator credential",
                                     "sealed.mcts.collab-claim.v1", std::move(stmt), sig};
        }
        throw std::runtime_error("identifiable abort: invalid collaborator tracing credential");
      }
      q_samples.push_back({col.u_i, col.d_i});
    }
    const auto q_poly = interpolate_scalar(q_samples);
    require(!q_poly.back().is_zero());

    // Probe the reconstruction box with fresh paired perturbations.
    const Index count = hidden_f + 2 * errors + 2;
    std::vector<SSample> samples;
    samples.reserve(count);
    for (Index round = 0; round < count; ++round) {
      SPoints inputs;
      for (Index i = hidden_f; i < k; ++i) {
        inputs.push_back({Scalar::random_nonzero(), Scalar::random_nonzero()});
      }
      const auto pivot = inputs.back();
      const auto delta = Scalar::random_nonzero();
      const auto first = box(inputs);
      inputs.back().y = pivot.y + delta;
      const auto diff = box(inputs) - first;
      inputs.pop_back();
      require(!diff.is_zero());
      const auto known = norm_prod(board_.auxiliary, pivot.x) * norm_prod(inputs, pivot.x);
      samples.push_back({pivot.x, delta / (diff * known)});
    }

    std::vector<Scalar> roots;
    split_roots_s(monic_s(bw_decode_s(samples, hidden_f, errors)), roots);
    std::vector<TypedTraceEvidence> proof;
    for (const auto& rx : roots) {
      const auto u = scalar_image(dom_, rx);
      const auto d = eval_spoly(q_poly, u);
      const auto cid = cred_id(dom_, u, d);
      proof.push_back({EvidenceKind::oracle_trace_evidence, dom_, cred_map_.at(cid), rx, d, false});
    }
    std::sort(proof.begin(), proof.end(),
              [](const auto& a, const auto& b) { return a.member < b.member; });
    require(proof.size() == hidden_f);
    verify_proof(proof);
    // Automatically retire ceremony after coordinate disclosure and persist across restarts (B2)!
    status_ = CeremonyStatus::retired_after_disclosure;
    if (registry_) registry_->retire(dom_);
    return proof;
  }
};

// Reconstruct secret via malicious-secure Pedersen-committed MPC (owner receives
// ONLY the constant secret, never any guardian's (x_i, y_i) coordinate!).
inline Scalar recover_secret_malicious(const PublicBoard& board, MaliciousMpc& mpc,
                                       const std::vector<VerifiedWire>& x_wires,
                                       const std::vector<VerifiedWire>& y_wires) {
  require(x_wires.size() == board.binding.threshold && y_wires.size() == board.binding.threshold);
  std::vector<VerifiedWire> xs, ys;
  for (const auto& a : board.auxiliary) {
    xs.push_back(mpc.constant(a.x));
    ys.push_back(mpc.constant(a.y));
  }
  for (Index i = 0; i < x_wires.size(); ++i) {
    xs.push_back(x_wires[i]);
    ys.push_back(y_wires[i]);
  }
  auto sum = mpc.constant(Scalar());
  for (Index i = 0; i < xs.size(); ++i) {
    auto num = ys[i];
    auto den = mpc.constant(Scalar::from_u64(1));
    for (Index j = 0; j < xs.size(); ++j) if (i != j) {
      num = mpc.multiply(num, xs[j]);
      den = mpc.multiply(den, mpc.sub_wires(xs[j], xs[i]));
    }
    auto mask = mpc.joint_random();
    const auto masked = mpc.open_verified(mpc.multiply(den, mask));
    require(!masked.is_zero());
    const auto inv_masked = masked.inv();
    sum = mpc.add_wires(sum, mpc.multiply(num, mpc.scale_wire(mask, inv_masked)));
  }
  return mpc.open_verified(sum);
}

// Reconstruct in the clear (used strictly inside oracle test boxes).
inline Scalar reconstruct_plain_s(const PublicBoard& board, const SPoints& inputs) {
  require(inputs.size() == board.binding.threshold);
  SPoints pts = board.auxiliary;
  pts.insert(pts.end(), inputs.begin(), inputs.end());
  return interpolate_scalar(pts).front();
}

}  // namespace sealed::research::malicious_cts
