#pragma once
#include "committee_state.hpp"

// Module A1: Dealerless Distributed Key Generation (DKG), Distributed Polynomial
// Sampling, Threshold Common Coin Generation, Public Verification, and
// Verifiable Misconduct Disqualification. Research only.
namespace sealed::research::dkg {
using namespace acss;

inline Digest session_id(const Epoch& epoch, Index degree, std::string_view purpose) {
  require(degree >= 1 && degree < epoch.roster.size() && !purpose.empty());
  Bytes b{'D', 'K', 'G', '1'};
  append_digest(b, epoch.id());
  codec::append_u32(b, static_cast<std::uint32_t>(degree));
  append(b, label(purpose));
  return crypto::sha256(b);
}

struct CommitmentMsg {
  Digest dkg_id;
  Index dealer = 0;
  Coeff coeffs;  // length == degree + 1
  Signature signature;

  Bytes body() const {
    Bytes b{'D', 'K', 'C', '1'};
    append_digest(b, dkg_id);
    codec::append_u32(b, static_cast<std::uint32_t>(dealer));
    append_coeff(b, coeffs);
    return b;
  }
  Digest digest() const { return crypto::sha256(body()); }
};
inline auto commit_tag() { return label("sealed.research.dkg.commit.v1"); }

inline Bytes encode_dkg_commit(const CommitmentMsg& m) {
  auto b = m.body();
  append_sig(b, m.signature);
  return b;
}
inline CommitmentMsg decode_dkg_commit(View in) {
  require(in.size() >= 4 + 32 + 8 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("DKC1")));
  Index off = 4;
  CommitmentMsg m{};
  m.dkg_id = read_digest(in, off);
  m.dealer = codec::read_u32(in, off);
  m.coeffs = read_coeff(in, off, 33);
  m.signature = read_sig(in, off);
  require(off == in.size());
  return m;
}

struct ShareMsg {
  Digest dkg_id;
  Digest commit_digest;
  Index dealer = 0;
  Index recipient = 0;
  F value;
  Signature signature;

  Bytes body() const {
    Bytes b{'D', 'K', 'S', '1'};
    append_digest(b, dkg_id);
    append_digest(b, commit_digest);
    codec::append_u32(b, static_cast<std::uint32_t>(dealer));
    codec::append_u32(b, static_cast<std::uint32_t>(recipient));
    append_field(b, value);
    return b;
  }
};
inline auto share_tag() { return label("sealed.research.dkg.share.v1"); }

inline Bytes encode_dkg_share(const ShareMsg& m) {
  auto b = m.body();
  append_sig(b, m.signature);
  return b;
}
inline ShareMsg decode_dkg_share(View in) {
  require(in.size() == 4 + 32 + 32 + 8 + 66 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("DKS1")));
  Index off = 4;
  ShareMsg m;
  m.dkg_id = read_digest(in, off);
  m.commit_digest = read_digest(in, off);
  m.dealer = codec::read_u32(in, off);
  m.recipient = codec::read_u32(in, off);
  m.value = read_field(in, off);
  m.signature = read_sig(in, off);
  return m;
}

struct AckMsg {
  Digest dkg_id;
  Digest commit_digest;
  Index dealer = 0;
  Index voter = 0;
  Signature signature;

  Bytes body() const {
    Bytes b{'D', 'K', 'A', '1'};
    append_digest(b, dkg_id);
    append_digest(b, commit_digest);
    codec::append_u32(b, static_cast<std::uint32_t>(dealer));
    codec::append_u32(b, static_cast<std::uint32_t>(voter));
    return b;
  }
};
inline auto ack_tag() { return label("sealed.research.dkg.ack.v1"); }

inline Bytes encode_dkg_ack(const AckMsg& m) {
  auto b = m.body();
  append_sig(b, m.signature);
  return b;
}
inline AckMsg decode_dkg_ack(View in) {
  require(in.size() == 4 + 32 + 32 + 8 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("DKA1")));
  Index off = 4;
  AckMsg m{};
  m.dkg_id = read_digest(in, off);
  m.commit_digest = read_digest(in, off);
  m.dealer = codec::read_u32(in, off);
  m.voter = codec::read_u32(in, off);
  m.signature = read_sig(in, off);
  return m;
}

// Publicly verifiable proof that a dealer signed a share inconsistent with its
// own signed Feldman commitment polynomial. Any verifier can check both ML-DSA
// signatures and disqualify the malicious dealer.
struct Accusation {
  CommitmentMsg commit;
  ShareMsg bad_share;
};

inline bool verify_commit(const Epoch& epoch, const Digest& dkg_id, Index degree,
                          const CommitmentMsg& c) {
  if (c.dkg_id != dkg_id || c.coeffs.size() != degree + 1 || c.coeffs.front() == Group{} ||
      c.coeffs.back() == Group{})
    return false;
  if (!c.dealer || c.dealer > epoch.roster.size()) return false;
  return crypto::VerificationKey::import_raw(epoch.roster.key(c.dealer))
      .verify(c.body(), commit_tag(), c.signature);
}

inline bool verify_share_sig(const Epoch& epoch, const Digest& dkg_id, const ShareMsg& s) {
  if (s.dkg_id != dkg_id || !s.dealer || s.dealer > epoch.roster.size() || !s.recipient ||
      s.recipient > epoch.roster.size())
    return false;
  return crypto::VerificationKey::import_raw(epoch.roster.key(s.dealer))
      .verify(s.body(), share_tag(), s.signature);
}

inline bool proves_inconsistent_share(const Epoch& epoch, const Digest& dkg_id, Index degree,
                                      const Accusation& acc) {
  if (!verify_commit(epoch, dkg_id, degree, acc.commit)) return false;
  if (!verify_share_sig(epoch, dkg_id, acc.bad_share)) return false;
  if (acc.commit.dealer != acc.bad_share.dealer ||
      acc.commit.digest() != acc.bad_share.commit_digest)
    return false;
  return Group::commit(acc.bad_share.value) != evaluate(acc.commit.coeffs, acc.bad_share.recipient);
}

struct CommitEquivocation {
  CommitmentMsg a, b;
};

inline bool proves_commit_equivocation(const Epoch& epoch, const Digest& dkg_id, Index degree,
                                       const CommitEquivocation& eq) {
  return eq.a.dealer == eq.b.dealer && eq.a.digest() != eq.b.digest() &&
         verify_commit(epoch, dkg_id, degree, eq.a) && verify_commit(epoch, dkg_id, degree, eq.b);
}

// Signed committee agreement over the qualifying dealer set Q and their exact
// commitment digests, ensuring every honest member derives the identical group
// public polynomial and commitment vector.
struct SetVote {
  Digest dkg_id;
  std::map<Index, Digest> qualified;  // dealer -> commit_digest
  Index voter = 0;
  Signature signature;

  Bytes body() const {
    Bytes b{'D', 'K', 'Q', '1'};
    append_digest(b, dkg_id);
    codec::append_u32(b, static_cast<std::uint32_t>(qualified.size()));
    for (const auto& [d, dig] : qualified) {
      codec::append_u32(b, static_cast<std::uint32_t>(d));
      append_digest(b, dig);
    }
    return b;
  }
  Digest set_digest() const { return crypto::sha256(body()); }
};
inline auto set_vote_tag() { return label("sealed.research.dkg.set.v1"); }

inline Bytes encode_set_vote(const SetVote& v) {
  auto b = v.body();
  codec::append_u32(b, static_cast<std::uint32_t>(v.voter));
  append_sig(b, v.signature);
  return b;
}
inline SetVote decode_set_vote(View in) {
  require(in.size() >= 4 + 32 + 8 + Signature{}.size() &&
          crypto::ct_equal(in.first(4), label("DKQ1")));
  Index off = 4;
  SetVote v{};
  v.dkg_id = read_digest(in, off);
  const auto n = codec::read_u32(in, off);
  require(n > 0 && n <= 32);
  for (Index i = 0; i < n; ++i) {
    auto d = codec::read_u32(in, off);
    auto dig = read_digest(in, off);
    require(v.qualified.emplace(d, dig).second);
  }
  v.voter = codec::read_u32(in, off);
  v.signature = read_sig(in, off);
  require(off == in.size());
  return v;
}

struct DkgOutput {
  Digest dkg_id;
  Choice qualified_dealers;
  Coeff public_coeffs;  // aggregate polynomial commitment C(X) = prod_{i in Q} C_i(X)
  Vector public_vector; // C(1), ..., C(n)
  F local_share;        // s_me = sum_{i in Q} f_i(me)

  CoinKey as_coin_key() const { return {public_coeffs, local_share}; }
  Share as_epoch_share(const Epoch& epoch, Index me) const { return {epoch.id(), me, local_share}; }
};

// Dealerless DKG participant state machine. Each node independently samples
// its own degree-d polynomial, verifies every peer's commitment and private
// share, disqualifies provably malicious dealers, votes on a common certified
// qualifying set Q (|Q| >= t+1), and derives its local aggregate share without
// any party ever knowing the aggregate polynomial or secret.
class Participant {
  const Epoch epoch_;
  const Index me_;
  const Index degree_;
  const Index quorum_;
  const Digest dkg_id_;
  const Key& signing_;

  Poly own_poly_;
  CommitmentMsg own_commit_;
  std::map<Index, ShareMsg> own_shares_;

  std::map<Index, CommitmentMsg> commits_;
  std::map<Index, F> verified_shares_;
  std::map<Index, std::set<Index>> acks_;  // dealer -> set of voters who acked commits_[dealer]
  std::set<Index> disqualified_;
  std::vector<Accusation> accusations_;
  std::vector<CommitEquivocation> equivocations_;

  // Set agreement: set_digest -> (qualified map, voters)
  std::map<Digest, std::map<Index, Digest>> candidate_sets_;
  std::map<Digest, std::set<Index>> set_votes_;
  std::optional<Digest> own_set_vote_;
  std::optional<Digest> agreed_set_;
  std::function<void(const Digest&)> on_lock_set_;

 public:
  Participant(Epoch epoch, Index me, Index degree, std::string_view purpose, const Key& key)
      : epoch_(std::move(epoch)),
        me_(me),
        degree_(degree),
        quorum_(epoch_.roster.size() - epoch_.t),
        dkg_id_(session_id(epoch_, degree_, purpose)),
        signing_(key) {
    require(key.export_public() == epoch_.roster.key(me_) && degree_ >= 1 &&
            degree_ < epoch_.roster.size());
    // Sample independent uniformly random degree-d polynomial with nonzero endpoints.
    do {
      own_poly_ = polynomial(degree_, F::random());
    } while (own_poly_.front() == F() || own_poly_.back() == F());

    own_commit_.dkg_id = dkg_id_;
    own_commit_.dealer = me_;
    own_commit_.coeffs = publish(own_poly_);
    own_commit_.signature = signing_.sign(own_commit_.body(), commit_tag());
    const auto cdig = own_commit_.digest();

    for (Index j = 1; j <= epoch_.roster.size(); ++j) {
      ShareMsg sm;
      sm.dkg_id = dkg_id_;
      sm.commit_digest = cdig;
      sm.dealer = me_;
      sm.recipient = j;
      sm.value = eval(own_poly_, F(j));
      sm.signature = signing_.sign(sm.body(), share_tag());
      own_shares_.emplace(j, std::move(sm));
    }

    // Accept own commitment and own share immediately.
    commits_.emplace(me_, own_commit_);
    verified_shares_.emplace(me_, own_shares_.at(me_).value);
    acks_[me_].insert(me_);
  }
  Participant(const Participant&) = delete;

  const Digest& id() const noexcept { return dkg_id_; }
  Index degree() const noexcept { return degree_; }
  const CommitmentMsg& own_commitment() const { return own_commit_; }
  const ShareMsg& share_for(Index peer) const { return own_shares_.at(peer); }
  const std::set<Index>& disqualified() const noexcept { return disqualified_; }
  const std::vector<Accusation>& accusations() const noexcept { return accusations_; }
  const std::vector<CommitEquivocation>& equivocations() const noexcept { return equivocations_; }

  // Receive a dealer's signed Feldman commitment. Detects equivocation.
  void accept_commitment(const CommitmentMsg& c) {
    require(verify_commit(epoch_, dkg_id_, degree_, c));
    if (disqualified_.contains(c.dealer)) return;
    auto it = commits_.find(c.dealer);
    if (it != commits_.end()) {
      if (it->second.digest() != c.digest()) {
        equivocations_.push_back({it->second, c});
        disqualified_.insert(c.dealer);
      }
      return;
    }
    commits_.emplace(c.dealer, c);
  }

  // Receive a private share from dealer. Returns either a signed AckMsg or
  // records a publicly verifiable Accusation and disqualifies the dealer.
  std::optional<AckMsg> accept_share(const ShareMsg& s) {
    require(verify_share_sig(epoch_, dkg_id_, s) && s.recipient == me_);
    if (disqualified_.contains(s.dealer)) return std::nullopt;
    auto cit = commits_.find(s.dealer);
    require(cit != commits_.end() && cit->second.digest() == s.commit_digest);
    if (Group::commit(s.value) != evaluate(cit->second.coeffs, me_)) {
      accusations_.push_back({cit->second, s});
      disqualified_.insert(s.dealer);
      return std::nullopt;
    }
    auto [it, inserted] = verified_shares_.emplace(s.dealer, s.value);
    if (!inserted) require(it->second == s.value);
    AckMsg ack{dkg_id_, s.commit_digest, s.dealer, me_, {}};
    ack.signature = signing_.sign(ack.body(), ack_tag());
    acks_[s.dealer].insert(me_);
    return ack;
  }

  void accept_accusation(const Accusation& acc) {
    require(proves_inconsistent_share(epoch_, dkg_id_, degree_, acc));
    disqualified_.insert(acc.commit.dealer);
    accusations_.push_back(acc);
  }

  void accept_equivocation(const CommitEquivocation& eq) {
    require(proves_commit_equivocation(epoch_, dkg_id_, degree_, eq));
    disqualified_.insert(eq.a.dealer);
    equivocations_.push_back(eq);
  }

  void accept_ack(const AckMsg& a) {
    require(a.dkg_id == dkg_id_ && a.dealer >= 1 && a.dealer <= epoch_.roster.size() &&
            a.voter >= 1 && a.voter <= epoch_.roster.size() &&
            crypto::VerificationKey::import_raw(epoch_.roster.key(a.voter))
                .verify(a.body(), ack_tag(), a.signature));
    if (disqualified_.contains(a.dealer)) return;
    auto cit = commits_.find(a.dealer);
    if (cit == commits_.end() || cit->second.digest() != a.commit_digest) return;
    acks_[a.dealer].insert(a.voter);
  }

  bool dealer_certified(Index dealer) const {
    if (disqualified_.contains(dealer)) return false;
    auto it = acks_.find(dealer);
    return it != acks_.end() && it->second.size() >= quorum_ && verified_shares_.contains(dealer);
  }

  // Build candidate qualifying set of all locally certified, non-disqualified
  // dealers (requires at least t+1 dealers so >= 1 is honest).
  std::map<Index, Digest> ready_dealers() const {
    std::map<Index, Digest> q;
    for (Index i = 1; i <= epoch_.roster.size(); ++i) {
      if (dealer_certified(i)) q.emplace(i, commits_.at(i).digest());
    }
    return q;
  }

  void set_lock_hook(std::function<void(const Digest&)> hook) { on_lock_set_ = std::move(hook); }

  // Vote on a proposed qualifying dealer set (must have >= t+1 certified
  // non-disqualified dealers matching our verified commitments and shares).
  // Persists the qualified-set lock BEFORE signing and emitting SetVote!
  //
  // Comparison to Das et al. high-threshold ADKG (USENIX Security '23, §4,
  // Alg. 1 & Fig. 2):
  //   - Das et al. run n parallel ACSS instances with low-degree paired sharing,
  //     then run MVBA/ABA over n-t qualified instances and extract the target
  //     degree; genesis coin bootstrap uses an independent genesis instance so
  //     later MVBA coins have no circularity.
  //   - Here we run n Feldman VSS instances with signed availability ACKs and
  //     durable quorum SetVote agreement on >= t+1 certified dealers (sufficient
  //     for honest-majority genesis and coin bootstrap; full asynchronous
  //     liveness under adversarial scheduling requires pairing with ABA/MVBA).
  SetVote vote_set(const std::map<Index, Digest>& proposed) {
    require(proposed.size() >= epoch_.t + 1);
    for (const auto& [d, dig] : proposed) {
      require(!disqualified_.contains(d) && dealer_certified(d) &&
              commits_.at(d).digest() == dig);
    }
    SetVote v{dkg_id_, proposed, me_, {}};
    const auto sd = v.set_digest();
    if (own_set_vote_) {
      require(*own_set_vote_ == sd);
    } else {
      // Persist durable qualified-set lock BEFORE a signature leaves this peer!
      if (on_lock_set_) on_lock_set_(sd);
      own_set_vote_ = sd;
    }
    v.signature = signing_.sign(v.body(), set_vote_tag());
    candidate_sets_.try_emplace(sd, proposed);
    set_votes_[sd].insert(me_);
    if (set_votes_[sd].size() >= quorum_) agreed_set_ = sd;
    return v;
  }

  void accept_set_vote(const SetVote& v) {
    require(v.dkg_id == dkg_id_ && v.qualified.size() >= epoch_.t + 1 && v.voter >= 1 &&
            v.voter <= epoch_.roster.size() &&
            crypto::VerificationKey::import_raw(epoch_.roster.key(v.voter))
                .verify(v.body(), set_vote_tag(), v.signature));
    for (const auto& [d, _] : v.qualified) require(!disqualified_.contains(d));
    const auto sd = v.set_digest();
    candidate_sets_.try_emplace(sd, v.qualified);
    set_votes_[sd].insert(v.voter);
    if (set_votes_[sd].size() >= quorum_) agreed_set_ = sd;
  }

  bool agreed() const noexcept { return agreed_set_.has_value(); }

  std::optional<std::map<Index, Digest>> agreed_dealers() const {
    if (!agreed_set_) return std::nullopt;
    return candidate_sets_.at(*agreed_set_);
  }

#ifdef SEALED_COMMITTEE_WHITEBOX_ORACLE
  // White-box test helper ONLY: recovers a dealer share via raw polynomial
  // interpolation. Disabled in real committee node binaries so raw dealer
  // polynomials are never reconstructed outside masked recovery.
  void recover_dealer_share(Index dealer, const Points& helper_shares) {
    require(!disqualified_.contains(dealer) && commits_.contains(dealer) &&
            helper_shares.size() == degree_ + 1);
    const auto& coeffs = commits_.at(dealer).coeffs;
    for (const auto& pt : helper_shares) {
      Group expected;
      for (auto it = coeffs.rbegin(); it != coeffs.rend(); ++it)
        expected = expected.power(pt.x).times(*it);
      require(Group::commit(pt.y) == expected);
    }
    auto poly = interpolate(helper_shares);
    auto y = eval(poly, F(me_));
    require(Group::commit(y) == evaluate(coeffs, me_));
    verified_shares_.emplace(dealer, std::move(y));
  }
#endif

  // Finalize aggregate public polynomial, commitment vector, and local share.
  DkgOutput finalize() const {
    require(agreed_set_.has_value());
    const auto& qual = candidate_sets_.at(*agreed_set_);
    require(qual.size() >= epoch_.t + 1);
    Coeff agg(degree_ + 1);
    F share_sum;
    Choice chosen;
    for (const auto& [dealer, dig] : qual) {
      require(!disqualified_.contains(dealer) && commits_.at(dealer).digest() == dig &&
              verified_shares_.contains(dealer));
      chosen.insert(dealer);
      const auto& c = commits_.at(dealer).coeffs;
      for (Index k = 0; k <= degree_; ++k) agg[k] = agg[k].times(c[k]);
      share_sum = share_sum + verified_shares_.at(dealer);
    }
    require(agg.front() != Group{} && agg.back() != Group{} &&
            Group::commit(share_sum) == evaluate(agg, me_));
    Vector vec;
    for (Index j = 1; j <= epoch_.roster.size(); ++j) vec.emplace(j, evaluate(agg, j));
    return {dkg_id_, std::move(chosen), std::move(agg), std::move(vec), std::move(share_sum)};
  }
};

}  // namespace sealed::research::dkg
