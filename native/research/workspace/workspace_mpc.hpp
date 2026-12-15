#pragma once
// P3: Secret-Shared 16-Slot Private Workspace MPC Backend over Shamir/Pedersen-VSS
// Shares (F_{2^521 - 1}, finite-field Pedersen commitments, Authenticated One-Time-Use
// Beaver Triples, Identifiable Abort, and Exact Cost Accounting).
//
// Matches the proving system to the multi-party trust model:
//   - Secret state x[0..15], one-hot selector b[0..15], value v, value bits d[0..15],
//     and updated state y[0..15] remain SECRET-SHARED across n committee nodes
//     (tested for n=4, t=1 and n=7, t=2).
//   - Only zero-check openings (`b_i*(b_i-1)=0`, `sum(b_i)-1=0`, `d_k*(d_k-1)=0`,
//     `sum(2^k d_k)-v=0`, and forbidden-slot checks) and Beaver masked openings
//     (`u-a`, `v-b`) are revealed during online execution!
//   - Tracks exact Beaver-triple stock, origin digest, and strict one-time use
//     (per Dumbo-MPC preprocessing accounting).
//   - Verifies Pedersen commitment continuity (`old_commit -> new_commit`) and
//     catches Byzantine share tampering with identifiable abort (`accused_party`).
//   - Honesty note: Finite-field Pedersen commitments are CLASSICAL (discrete-log).
//     Cross-party payload sizes are estimated from the fixed encoding widths in
//     this single-process benchmark/verifier; physical multi-host WAN/LAN network
//     latency is separate and must be measured on real hosts.

#include "../commitment.hpp"
#include "workspace_kernel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace sealed::research::workspace::mpc {

using sealed::research::F;
using sealed::research::Index;
using sealed::research::Poly;
using sealed::research::fast::Group;
using sealed::research::require;

// Transparent hash-to-subgroup generators G, H of prime order p = 2^521 - 1
// (no known discrete log between G and H; classical discrete-log assumption!).
inline Group pedersen_G() {
  static const Group G = Group::base(label("sealed.ws.mpc.pedersen.G.v1"));
  return G;
}
inline Group pedersen_H() {
  static const Group H = Group::base(label("sealed.ws.mpc.pedersen.H.v1"));
  return H;
}

inline Group pedersen_commit_field(const F& val, const F& blind) {
  return pedersen_G().power(val).times(pedersen_H().power(blind));
}

inline F eval_poly_horner(const Poly& coeffs, const F& x) {
  F acc(0);
  for (std::size_t i = coeffs.size(); i-- > 0;) {
    acc = acc * x + coeffs[i];
  }
  return acc;
}

inline F lagrange_at_zero(const std::vector<Index>& xs, Index target_x) {
  F num(1), den(1);
  const F xt(target_x);
  for (Index xj : xs) {
    if (xj == target_x) continue;
    num = num * (F(0) - F(xj));
    den = den * (xt - F(xj));
  }
  return num / den;
}

// Per-party share of a secret-shared wire [x] = (x_i, r_i) with public
// per-party Pedersen commitments C_i = G^x_i H^r_i and public secret
// commitment C_0 = G^x H^r (reconstructible homomorphically from C_i).
struct SharedWire {
  std::vector<F> val_shares;    // index i -> party (i+1)
  std::vector<F> blind_shares;  // index i -> party (i+1)
  std::vector<Group> commits;   // C_i = G^val_shares[i] H^blind_shares[i]
  Group secret_commit;          // C_0 = G^x H^r

  SharedWire add(const SharedWire& o) const {
    require(val_shares.size() == o.val_shares.size());
    SharedWire r;
    const std::size_t n = val_shares.size();
    r.val_shares.reserve(n);
    r.blind_shares.reserve(n);
    r.commits.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      r.val_shares.push_back(val_shares[i] + o.val_shares[i]);
      r.blind_shares.push_back(blind_shares[i] + o.blind_shares[i]);
      r.commits.push_back(commits[i].times(o.commits[i]));
    }
    r.secret_commit = secret_commit.times(o.secret_commit);
    return r;
  }

  SharedWire sub(const SharedWire& o) const {
    require(val_shares.size() == o.val_shares.size());
    SharedWire r;
    const std::size_t n = val_shares.size();
    r.val_shares.reserve(n);
    r.blind_shares.reserve(n);
    r.commits.reserve(n);
    const F neg1 = F(0) - F(1);
    for (std::size_t i = 0; i < n; ++i) {
      r.val_shares.push_back(val_shares[i] - o.val_shares[i]);
      r.blind_shares.push_back(blind_shares[i] - o.blind_shares[i]);
      r.commits.push_back(commits[i].times(o.commits[i].power(neg1)));
    }
    r.secret_commit = secret_commit.times(o.secret_commit.power(neg1));
    return r;
  }

  SharedWire add_public(const F& c) const {
    SharedWire r = *this;
    const Group cG = pedersen_G().power(c);
    for (std::size_t i = 0; i < r.val_shares.size(); ++i) {
      r.val_shares[i] = r.val_shares[i] + c;
      r.commits[i] = r.commits[i].times(cG);
    }
    r.secret_commit = r.secret_commit.times(cG);
    return r;
  }

  SharedWire mul_public(const F& c) const {
    SharedWire r;
    const std::size_t n = val_shares.size();
    r.val_shares.reserve(n);
    r.blind_shares.reserve(n);
    r.commits.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      r.val_shares.push_back(val_shares[i] * c);
      r.blind_shares.push_back(blind_shares[i] * c);
      r.commits.push_back(commits[i].power(c));
    }
    r.secret_commit = secret_commit.power(c);
    return r;
  }
};

struct BeaverTriple {
  std::uint64_t triple_id = 0;
  Digest origin_batch_id{};
  SharedWire a;
  SharedWire b;
  SharedWire c;
};

struct MpcAbort {
  Index accused_party = 0;  // 1..n
  std::string reason;
};

struct MpcMetrics {
  Index n = 0;
  Index t = 0;
  std::size_t triples_used = 0;
  // Two hypothetical opening batches. The in-process harness runs sequentially.
  static constexpr std::size_t modeled_opening_batches = 2;
  std::size_t offline_preproc_bytes = 0;
  std::size_t online_broadcast_bytes = 0;
  std::size_t commitment_bytes = 0;
  double offline_ms = 0.0;
  double online_ms = 0.0;
  double verify_ms = 0.0;
};

class WorkspaceMpcEngine {
  Index n_ = 0;
  Index t_ = 0;
  Digest ceremony_id_{};
  std::vector<F> lagrange_at_zero_;  // Lagrange weights for parties {1..t+1} at x=0
  std::vector<BeaverTriple> triple_pool_;
  std::set<std::uint64_t> consumed_triples_;
  std::uint64_t next_triple_id_ = 1;
  std::optional<MpcAbort> last_abort_;

  // Accounting counters per run
  std::size_t run_online_bytes_ = 0;
  std::size_t run_triples_used_ = 0;
  double run_verify_ms_ = 0.0;

  static constexpr std::size_t kFieldBytes = 66;
  static constexpr std::size_t kCommitBytes = 67;  // fast::Group modulo 336p + 1

  SharedWire shamir_share_internal(const F& secret, const F& blind_secret) const {
    Poly pv;
    Poly pr;
    pv.reserve(t_ + 1);
    pr.reserve(t_ + 1);
    pv.push_back(secret);
    pr.push_back(blind_secret);
    for (Index d = 0; d < t_; ++d) {
      pv.push_back(F::random());
      pr.push_back(F::random());
    }
    SharedWire w;
    w.val_shares.reserve(n_);
    w.blind_shares.reserve(n_);
    w.commits.reserve(n_);
    for (Index i = 1; i <= n_; ++i) {
      F xi = eval_poly_horner(pv, F(i));
      F ri = eval_poly_horner(pr, F(i));
      w.val_shares.push_back(xi);
      w.blind_shares.push_back(ri);
      w.commits.push_back(pedersen_commit_field(xi, ri));
    }
    w.secret_commit = pedersen_commit_field(secret, blind_secret);
    return w;
  }

 public:
  WorkspaceMpcEngine(Index n, Index t, Digest ceremony_id)
      : n_(n), t_(t), ceremony_id_(ceremony_id) {
    require(n_ >= 3 * t_ + 1 && t_ >= 1);
    std::vector<Index> xs;
    for (Index i = 1; i <= t_ + 1; ++i) xs.push_back(i);
    for (Index i = 1; i <= t_ + 1; ++i) {
      lagrange_at_zero_.push_back(lagrange_at_zero(xs, i));
    }
  }

  Index n() const noexcept { return n_; }
  Index t() const noexcept { return t_; }
  std::size_t available_triples() const noexcept { return triple_pool_.size(); }
  std::size_t consumed_triple_count() const noexcept { return consumed_triples_.size(); }
  const std::optional<MpcAbort>& last_abort() const noexcept { return last_abort_; }

  void reset_run_counters() noexcept {
    run_online_bytes_ = 0;
    run_triples_used_ = 0;
    run_verify_ms_ = 0.0;
    last_abort_.reset();
  }

  SharedWire share_secret(const F& secret) const { return shamir_share_internal(secret, F::random()); }

  // Offline preprocessing: generate `count` authenticated one-time-use Beaver triples
  // bound to `ceremony_id_`. Returns modeled offline payload bytes and elapsed ms.
  std::pair<std::size_t, double> preprocess_triples(std::size_t count) {
    const auto t0 = std::chrono::steady_clock::now();
    Bytes batch_seed;
    batch_seed.insert(batch_seed.end(), ceremony_id_.begin(), ceremony_id_.end());
    codec::append_u64(batch_seed, next_triple_id_);
    const Digest batch_id = crypto::sha256(batch_seed);

    for (std::size_t k = 0; k < count; ++k) {
      const F a = F::random();
      const F b = F::random();
      const F c = a * b;
      BeaverTriple tr{};
      tr.triple_id = next_triple_id_++;
      tr.origin_batch_id = batch_id;
      tr.a = share_secret(a);
      tr.b = share_secret(b);
      tr.c = share_secret(c);
      triple_pool_.push_back(std::move(tr));
    }
    const auto t1 = std::chrono::steady_clock::now();
    // Per triple: 3 wires * (n_ * (2 * 66B shares + 67B commit) + 67B secret_commit)
    const std::size_t bytes_per_triple = 3 * (n_ * (2 * kFieldBytes + kCommitBytes) + kCommitBytes);
    return {count * bytes_per_triple, std::chrono::duration<double, std::milli>(t1 - t0).count()};
  }

  // Consume one Beaver triple strictly ONCE (rejects reuse or exhaustion!).
  BeaverTriple take_triple() {
    if (triple_pool_.empty()) {
      throw std::runtime_error("Beaver triple pool exhausted");
    }
    BeaverTriple tr = std::move(triple_pool_.back());
    triple_pool_.pop_back();
    if (!consumed_triples_.insert(tr.triple_id).second) {
      throw std::runtime_error("Beaver triple reuse detected and rejected");
    }
    ++run_triples_used_;
    return tr;
  }

  // Explicitly test rejecting a reused triple ID!
  void assert_triple_not_reused(const BeaverTriple& tr) {
    if (consumed_triples_.contains(tr.triple_id)) {
      throw std::runtime_error("Beaver triple reuse detected and rejected");
    }
  }

  // Pedersen-verified opening of a shared wire with identifiable abort!
  // If `corrupt_party` (1..n) is non-zero, injects a Byzantine share tamper from
  // that party to verify identifiable abort catches the exact culprit.
  F open_verified(const SharedWire& w, Index corrupt_party = 0) {
    require(w.val_shares.size() == n_ && w.blind_shares.size() == n_ && w.commits.size() == n_);
    const auto tv0 = std::chrono::steady_clock::now();
    std::vector<F> vs = w.val_shares;
    std::vector<F> rs = w.blind_shares;
    if (corrupt_party >= 1 && corrupt_party <= n_) {
      vs[corrupt_party - 1] = vs[corrupt_party - 1] + F(1);
    }

    // Model the opening payload once per sender, excluding framing and fanout: n parties each broadcast (val_i, blind_i)
    run_online_bytes_ += n_ * (2 * kFieldBytes);

    // Every party's opening MUST match its Pedersen share commitment C_i!
    for (Index i = 1; i <= n_; ++i) {
      const Group check = pedersen_commit_field(vs[i - 1], rs[i - 1]);
      if (!(check == w.commits[i - 1])) {
        last_abort_ = MpcAbort{i, "Pedersen share opening mismatch (identifiable abort)"};
        throw std::runtime_error("identifiable abort: Byzantine share opening from party " +
                                 std::to_string(i));
      }
    }
    // Reconstruct secret & blinding from first t+1 shares and verify against C_0!
    F sec(0), blind(0);
    for (Index i = 0; i <= t_; ++i) {
      sec = sec + vs[i] * lagrange_at_zero_[i];
      blind = blind + rs[i] * lagrange_at_zero_[i];
    }
    if (!(pedersen_commit_field(sec, blind) == w.secret_commit)) {
      last_abort_ = MpcAbort{0, "reconstructed secret commitment mismatch"};
      throw std::runtime_error("reconstructed secret commitment mismatch");
    }
    const auto tv1 = std::chrono::steady_clock::now();
    run_verify_ms_ += std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    return sec;
  }

  // Malicious-secure Beaver multiplication [u] * [v] using a one-time triple!
  SharedWire multiply_with_triple(const SharedWire& u, const SharedWire& v,
                                  const BeaverTriple& tr, Index corrupt_party = 0) {
    const F d = open_verified(u.sub(tr.a), corrupt_party);
    const F e = open_verified(v.sub(tr.b), 0);
    // [u*v] = [c] + d*[b] + e*[a] + d*e
    return tr.c.add(tr.b.mul_public(d)).add(tr.a.mul_public(e)).add_public(d * e);
  }

  SharedWire multiply(const SharedWire& u, const SharedWire& v, Index corrupt_party = 0) {
    BeaverTriple tr = take_triple();
    return multiply_with_triple(u, v, tr, corrupt_party);
  }

  // Secret-shared 16-slot workspace state + public Pedersen commitment vector!
  struct SharedWorkspaceState {
    std::array<SharedWire, kSlotCount> slots;
    Digest vector_commit() const {
      Bytes b{'S', 'W', 'M', 'C', '1'};
      for (std::size_t i = 0; i < kSlotCount; ++i) {
        auto pt = slots[i].secret_commit.bytes();
        b.insert(b.end(), pt.begin(), pt.end());
      }
      return crypto::sha256(b);
    }
  };

  struct SharedWorkspaceInput {
    std::array<SharedWire, kSlotCount> one_hot;
    SharedWire new_value;
    std::array<SharedWire, kValueBits> value_bits;
  };

  SharedWorkspaceState share_state(const std::array<std::uint16_t, kSlotCount>& plain) const {
    SharedWorkspaceState st;
    for (std::size_t i = 0; i < kSlotCount; ++i) st.slots[i] = share_secret(F(plain[i]));
    return st;
  }

  SharedWorkspaceInput share_intent(std::size_t slot_index, std::uint16_t value) const {
    require(slot_index < kSlotCount);
    SharedWorkspaceInput in;
    for (std::size_t i = 0; i < kSlotCount; ++i) {
      in.one_hot[i] = share_secret(F(i == slot_index ? 1u : 0u));
    }
    in.new_value = share_secret(F(value));
    for (std::size_t k = 0; k < kValueBits; ++k) {
      in.value_bits[k] = share_secret(F((value >> k) & 1u));
    }
    return in;
  }

  // Execute the EXACT 16-slot oblivious private workspace kernel over secret shares!
  // Consumes exactly 48 one-time Beaver triples:
  //   - 16 boolean checks: b_i * (b_i - 1) == 0
  //   - 16 range bit checks: d_k * (d_k - 1) == 0
  //   - 16 oblivious updates: y_i = x_i + b_i * (v - x_i)
  // Plus linear zero-checks (0 triples):
  //   - sum(b_i) - 1 == 0
  //   - sum(2^k * d_k) - v == 0
  //   - b_i == 0 for every forbidden policy slot (allow_i == 0)
  struct UpdateOutput {
    SharedWorkspaceState next_state;
    Digest old_commit{};
    Digest new_commit{};
    MpcMetrics metrics{};
  };

  UpdateOutput evaluate_16slot_mpc(const WorkspacePolicy& pol,
                                   const SharedWorkspaceState& parent,
                                   const SharedWorkspaceInput& input,
                                   Index corrupt_party_on_first_mul = 0) {
    reset_run_counters();
    const Digest old_commit = parent.vector_commit();
    const auto t0 = std::chrono::steady_clock::now();
    const F zero(0), one(1);
    const F neg_one = zero - one;

    // 1. One-hot checks: b_i * (b_i - 1) == 0 (16 triples) + sum(b_i) - 1 == 0 + allowlist
    SharedWire sum_b = input.one_hot[0];
    for (std::size_t i = 0; i < kSlotCount; ++i) {
      const Index corrupt = (i == 0) ? corrupt_party_on_first_mul : 0;
      SharedWire prod = multiply(input.one_hot[i], input.one_hot[i].add_public(neg_one), corrupt);
      if (open_verified(prod) != zero) {
        throw std::runtime_error("MPC constraint failed: non-boolean one_hot bit");
      }
      if (!pol.allowed_slots[i]) {
        if (open_verified(input.one_hot[i]) != zero) {
          throw std::runtime_error("MPC constraint failed: forbidden policy slot");
        }
      }
      if (i > 0) sum_b = sum_b.add(input.one_hot[i]);
    }
    if (open_verified(sum_b.add_public(neg_one)) != zero) {
      throw std::runtime_error("MPC constraint failed: sum(b_i) != 1");
    }

    // 2. 16-bit range proof checks: d_k * (d_k - 1) == 0 (16 triples) + sum(2^k * d_k) - v == 0
    F pow2(1);
    SharedWire v_acc = input.value_bits[0];
    for (std::size_t k = 0; k < kValueBits; ++k) {
      SharedWire prod = multiply(input.value_bits[k], input.value_bits[k].add_public(neg_one));
      if (open_verified(prod) != zero) {
        throw std::runtime_error("MPC constraint failed: non-boolean value bit");
      }
      if (k > 0) {
        pow2 = pow2 + pow2;
        v_acc = v_acc.add(input.value_bits[k].mul_public(pow2));
      }
    }
    if (open_verified(v_acc.sub(input.new_value)) != zero) {
      throw std::runtime_error("MPC constraint failed: 16-bit range proof mismatch");
    }

    // 3. Oblivious 16-slot update: y_i = x_i + b_i * (v - x_i) (16 triples)
    SharedWorkspaceState next;
    for (std::size_t i = 0; i < kSlotCount; ++i) {
      SharedWire diff = input.new_value.sub(parent.slots[i]);
      SharedWire delta = multiply(input.one_hot[i], diff);
      next.slots[i] = parent.slots[i].add(delta);
    }

    // 4. Verify Pedersen commitment continuity for all 16 output slots!
    const auto tv0 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < kSlotCount; ++i) {
      // Homomorphically reconstruct C_0 from party share commitments C_1..C_{t+1}
      // and confirm equality with `next.slots[i].secret_commit`!
      Group recon = next.slots[i].commits[0].power(lagrange_at_zero_[0]);
      for (Index p = 1; p <= t_; ++p) {
        recon = recon.times(next.slots[i].commits[p].power(lagrange_at_zero_[p]));
      }
      require(recon == next.slots[i].secret_commit);
    }
    const Digest new_commit = next.vector_commit();
    const auto tv1 = std::chrono::steady_clock::now();
    run_verify_ms_ += std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    const auto t1 = std::chrono::steady_clock::now();

    MpcMetrics met{};
    met.n = n_;
    met.t = t_;
    met.triples_used = run_triples_used_;
    met.online_broadcast_bytes = run_online_bytes_;
    met.commitment_bytes = kSlotCount * (n_ + 1) * kCommitBytes;
    met.online_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    met.verify_ms = run_verify_ms_;
    return {std::move(next), old_commit, new_commit, met};
  }
};

}  // namespace sealed::research::workspace::mpc
