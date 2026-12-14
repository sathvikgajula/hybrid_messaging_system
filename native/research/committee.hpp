#pragma once

// Research only. Variable-time field operations for synthetic inputs. Never link into clients.
#include "sealed/codec.hpp"
#include "sealed/direct_session.hpp"
#include <openssl/bn.h>
#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sealed::research {
using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using crypto::Signature;
using Key = crypto::SigningKey;
using Digest = std::array<Byte, 32>;
using Index = std::size_t;

inline void require(bool value) {
  if (!value) throw std::runtime_error("committee validation failed");
}
inline View label(std::string_view s) { return {reinterpret_cast<const Byte*>(s.data()), s.size()}; }
inline void append(Bytes& out, View b) { out.insert(out.end(), b.begin(), b.end()); }

// F_(2^521-1). Canonical field encodings, never reduce adversarial input modulo p.
class F {
  using Ptr = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
  Ptr v{BN_new(), BN_clear_free};
  static const BIGNUM* p() {
    static const auto prime = [] {
      Ptr n(BN_new(), BN_clear_free);
      require(n && BN_set_bit(n.get(), 521) && BN_sub_word(n.get(), 1));
      return n;
    }();
    return prime.get();
  }
  static BN_CTX* ctx() {
    thread_local std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> c(BN_CTX_new(), BN_CTX_free);
    require(c != nullptr);
    return c.get();
  }
 public:
  explicit F(Index n = 0) { require(v && n <= 65535 && BN_set_word(v.get(), static_cast<BN_ULONG>(n))); }
  F(const F& other) : F() { require(BN_copy(v.get(), other.v.get()) != nullptr); }
  F(F&&) noexcept = default;
  F& operator=(F x) noexcept { v.swap(x.v); return *this; }
  static F random() {
    F a;
    require(BN_priv_rand_range(a.v.get(), p()) == 1);
    return a;
  }
  static F decode(View bytes) {
    F a;
    require(bytes.size() == 66 && BN_bin2bn(bytes.data(), 66, a.v.get()) && BN_cmp(a.v.get(), p()) < 0);
    return a;
  }
  void encode(std::span<Byte> bytes) const {
    require(bytes.size() == 66 && BN_bn2binpad(v.get(), bytes.data(), 66) == 66);
  }
  bool operator==(const F& b) const { return BN_cmp(v.get(), b.v.get()) == 0; }
  F operator+(const F& b) const {
    F a; require(BN_mod_add(a.v.get(), v.get(), b.v.get(), p(), ctx()) == 1); return a;
  }
  F operator-(const F& b) const {
    F a; require(BN_mod_sub(a.v.get(), v.get(), b.v.get(), p(), ctx()) == 1); return a;
  }
  F operator*(const F& b) const {
    F a; require(BN_mod_mul(a.v.get(), v.get(), b.v.get(), p(), ctx()) == 1); return a;
  }
  F operator/(const F& b) const {
    F inv;
    require(!BN_is_zero(b.v.get()) && BN_mod_inverse(inv.v.get(), b.v.get(), p(), ctx()));
    return *this * inv;
  }
};

using Poly = std::vector<F>;  // constant term first
struct Point { F x, y; };
using Points = std::vector<Point>;
inline F eval(const Poly& p, const F& x) {
  F a;
  for (auto i = p.rbegin(); i != p.rend(); ++i) a = a * x + *i;
  return a;
}
inline Poly interpolate(const Points& points) {
  require(!points.empty() && points.size() <= 65);
  Poly result(points.size());
  for (Index i = 0; i < points.size(); ++i) {
    Poly basis{F(1)};
    F den(1);
    for (Index j = 0; j < points.size(); ++j) if (j != i) {
      const F& x = points[j].x;
      den = den * (points[i].x - x);
      basis.emplace_back();
      for (Index k = basis.size()-1; k; --k) basis[k] = basis[k-1] - x * basis[k];
      basis[0] = F() - x * basis[0];
    }
    auto scale = points[i].y / den;
    for (Index k = 0; k < basis.size(); ++k) result[k] = result[k] + scale * basis[k];
  }
  return result;
}

// Each receipt follows an independent out-of-band check. Signatures cannot establish
// that humans met. The caller must already trust the owner key and the roster digest.
struct Enrollment { Bytes device; Signature owner, possession; };
inline Bytes enrollment(View owner, View device, const Digest& ceremony) {
  require(ceremony != Digest{} && owner.size() == direct::kMlDsaPkBytes &&
          device.size() == direct::kMlDsaPkBytes && !crypto::ct_equal(owner, device));
  Bytes b;
  append(b, ceremony); append(b, owner); append(b, device);
  return b;
}
inline Enrollment pair(const Key& owner, const Key& device, const Digest& ceremony) {
  auto b = enrollment(owner.export_public(), device.export_public(), ceremony);
  return {device.export_public(), owner.sign(b, label("sealed.research.enroll.v1")),
          device.sign(b, label("sealed.research.accept.v1"))};
}
class Roster {
  std::vector<Bytes> members;
  Digest digest{}, owner_id{};
 public:
  Roster(View owner, const Digest& ceremony, const std::vector<Enrollment>& entries) {
    require(!entries.empty() && entries.size() <= 32);
    auto vk = crypto::VerificationKey::import_raw(owner);
    owner_id = crypto::sha256(owner);
    Bytes b;
    append(b, owner_id); append(b, ceremony);
    std::set<Digest> seen;
    for (const auto& e : entries) {
      auto msg = enrollment(owner, e.device, ceremony);
      auto id = direct::derive_device_id(e.device);
      require(seen.insert(id).second && vk.verify(msg, label("sealed.research.enroll.v1"), e.owner));
      require(crypto::VerificationKey::import_raw(e.device).verify(
          msg, label("sealed.research.accept.v1"), e.possession));
      append(b, id);
      members.push_back(e.device);
    }
    digest = crypto::sha256(b);
  }
  const Bytes& key(Index i) const { require(i && i <= size()); return members.at(i-1); }
  Index size() const { return members.size(); }
  Digest id() const { return digest; }
  Digest owner() const { return owner_id; }
};

struct Epoch {
  Roster roster;
  std::uint64_t number;
  Index t;
  Digest history;
  Digest id() const {
    require(t && t <= 10 && 3*t+1 <= roster.size() && history != Digest{});
    Bytes b;
    append(b, roster.id()); append(b, history);
    codec::append_u64(b, number); codec::append_u64(b, t);
    return crypto::sha256(b);
  }
};

// A certificate freezes the parent, both ordered committees, the epoch and dealers.
// Honest voters must externally enforce one successor per parent across restarts.
enum class Side : Byte { source=1, successor=2 };
struct Vote { Side side; Index signer; Signature signature; };
class Plan {
  std::set<Index> sources, successors;
  static Digest link(const Epoch& old, const Roster& next, const std::set<Index>& chosen) {
    require(old.number != std::numeric_limits<std::uint64_t>::max() &&
            old.roster.owner() == next.owner() && chosen.size() >= old.t+1);
    Bytes b;
    append(b, old.id()); append(b, next.id());
    for (auto i : chosen) { (void)next.key(i); codec::append_u64(b, i); }
    return crypto::sha256(b);
  }
 public:
  const Epoch before, after;
  const std::set<Index> dealers;
  Plan(Epoch old, Roster next, std::set<Index> chosen)
      : before(std::move(old)), after{next,before.number+1,before.t,link(before,next,chosen)},
        dealers(std::move(chosen)) { (void)after.id(); }
  Bytes ballot(Side side,Index index) const {
    require(side==Side::source || side==Side::successor);
    Bytes b{static_cast<Byte>(side)};
    append(b,after.id()); codec::append_u64(b,index);
    return b;
  }
  Vote sign(Side side,Index i,const Key& voter) const {
    const auto& roster=side==Side::source?before.roster:after.roster;
    require(roster.key(i)==voter.export_public());
    return {side,i,voter.sign(ballot(side,i),label("sealed.research.plan.v1"))};
  }
  void accept(const Vote& v) {
    const bool old=v.side==Side::source;
    const auto& roster=old?before.roster:after.roster;
    require(crypto::VerificationKey::import_raw(roster.key(v.signer)).verify(
        ballot(v.side,v.signer),label("sealed.research.plan.v1"),v.signature));
    (old?sources:successors).insert(v.signer);
  }
  bool approved() const {
    return sources.size()>=before.roster.size()-before.t &&
           successors.size()>=after.roster.size()-after.t;
  }
};

// B(X,Y) has degrees (t,2t). Each resident holds only its own row B(i,Y).
// One per contributor, never a matrix assembled from the aggregate secret.
class Contribution {
  std::vector<Poly> coeff;
 public:
  enum class Kind { genesis, refresh };
  Contribution(Index t, Kind kind) {
    require(t && t <= 10);
    coeff.resize(t+1);
    for (auto& row : coeff)
      for (Index j = 0; j <= 2*t; ++j) row.push_back(F::random());
    if (kind == Kind::refresh) coeff[0][0] = F();
  }
  Poly row(Index i) const {
    require(i && i <= 32);
    Poly out(coeff.front().size());
    for (auto k = coeff.rbegin(); k != coeff.rend(); ++k)
      for (Index j=0; j<out.size(); ++j) out[j] = out[j]*F(i)+k->at(j);
    return out;
  }
  Poly column(Index j) const {
    require(j && j <= 32);
    Poly out;
    for (const auto& row : coeff) out.push_back(eval(row, F(j)));
    return out;
  }
};
inline void add(Poly& a, const Poly& b) {
  require(a.size() == b.size());
  for (Index i=0; i<a.size(); ++i) a[i] = a[i]+b[i];
}
struct Row { Digest epoch; Index member; Poly value; };
enum class Phase : Byte { reduce=1, refresh=2, expand=3 };
struct Slot {
  Digest plan;
  Phase phase;
  Index sender, receiver;
  bool operator==(const Slot&) const = default;
};
struct Receipt { Slot slot; Digest commitment; Signature signature; };
struct Packet { Receipt receipt; Poly values; };
inline Bytes statement(const Slot& s, const Digest& d) {
  Bytes b;
  append(b,s.plan); b.push_back(static_cast<Byte>(s.phase));
  codec::append_u64(b,s.sender); codec::append_u64(b,s.receiver);
  append(b,d);
  return b;
}
inline const Bytes& signer(const Plan& p, const Slot& s) {
  require(p.approved() && s.plan == p.after.id());
  (void)p.after.roster.key(s.receiver);
  if (s.phase == Phase::reduce) return p.before.roster.key(s.sender);
  require(s.phase == Phase::expand || (s.phase == Phase::refresh && p.dealers.contains(s.sender)));
  return p.after.roster.key(s.sender);
}
inline Digest commit(const Poly& v) {
  require(!v.empty() && v.size() <= 11);
  crypto::Secret b(66*v.size());
  for (Index i=0; i<v.size(); ++i) v[i].encode(b.writable().subspan(i*66,66));
  return crypto::sha256(b.view());
}
inline Packet issue(const Plan& p, const Key& k, Slot s, Poly v) {
  require(k.export_public() == signer(p,s));
  auto d=commit(v);
  return {{s,d,k.sign(statement(s,d),label("sealed.research.handoff.v1"))},std::move(v)};
}
inline Packet reduce(const Plan& p, const Row& r, Index j, const Key& key) {
  require(r.epoch == p.before.id() && r.value.size() == 2*p.before.t+1);
  return issue(p,key,{p.after.id(),Phase::reduce,r.member,j},{eval(r.value,F(j))});
}
inline bool valid(const Plan& p, const Receipt& r) {
  return crypto::VerificationKey::import_raw(signer(p,r.slot)).verify(
    statement(r.slot,r.commitment),label("sealed.research.handoff.v1"),r.signature);
}
struct Conflict { Receipt a,b; };
inline bool proves_conflict(const Plan& p, const Conflict& e) {
  return e.a.slot == e.b.slot && e.a.commitment != e.b.commitment && valid(p,e.a) && valid(p,e.b);
}

// One event loop per successor. No coordinator collects the shares. Messages
// may arrive early, out of order or more than once. A conflict poisons this run.
class Handoff {
  using Inbox = std::map<Index,Packet>;
  const Plan plan;
  const Index me;
  Inbox old, zeros, updated;
  std::optional<Conflict> proof;
  std::optional<Poly> column;
  bool closed=false;

  Poly fit(const Inbox& box, Index need) {
    require(box.size() >= need);
    Points samples;
    for (const auto& [i,p] : box) {
      if (samples.size() == need) break;
      samples.push_back({F(i),p.values.at(0)});
    }
    auto poly = interpolate(samples);
    for (const auto& [i,p] : box) if (eval(poly,F(i)) != p.values.at(0)) {
      closed=true;
      throw std::runtime_error("inconsistent evaluations, no attributable proof");
    }
    return poly;
  }
 public:
  Handoff(const Plan& p, Index receiver) : plan(p), me(receiver) { require(plan.approved()); (void)plan.after.roster.key(me); }
  Handoff(const Handoff&) = delete;
  const auto& evidence() const { return proof; }
  // Reveal missing indices only to the local retry scheduler. A delayed peer
  // is never blamed or removed by a timeout.
  std::vector<Index> missing(Phase phase) const {
    require(!closed && (phase==Phase::reduce || phase==Phase::expand || phase==Phase::refresh));
    auto& inbox=phase==Phase::reduce?old:phase==Phase::refresh?zeros:updated;
    const auto n=phase==Phase::reduce?plan.before.roster.size():plan.after.roster.size();
    const auto needed=phase==Phase::reduce?plan.before.t+1:
                      phase==Phase::expand?2*plan.after.t+1:plan.dealers.size();
    std::vector<Index> absent;
    if (inbox.size()<needed)
      for (Index i=1;i<=n;++i)
        if ((phase!=Phase::refresh || plan.dealers.contains(i)) && !inbox.contains(i))
          absent.push_back(i);
    return absent;
  }
  bool ready() const { return !closed && old.size()>plan.before.t && zeros.size()==plan.dealers.size(); }
  void accept(Packet packet) {
    const auto& r=packet.receipt;
    const auto s=r.slot;
    require(!closed && s.receiver == me && packet.values.size() ==
      (s.phase==Phase::refresh ? plan.after.t+1 : 1) &&
      commit(packet.values)==r.commitment && valid(plan,r));
    auto& box=s.phase==Phase::reduce ? old : s.phase==Phase::refresh ? zeros : updated;
    auto it=box.find(s.sender);
    if (it!=box.end()) {
      if (it->second.receipt.commitment!=r.commitment) {
        proof=Conflict{it->second.receipt,r}; closed=true;
        throw std::runtime_error("signed equivocation");
      }
      return;
    }
    box.emplace(s.sender,std::move(packet));
    if (column && s.phase==Phase::reduce) (void)fit(old,plan.before.t+1);
  }
  Packet expand(Index receiver,const Key& k) {
    require(ready());
    if (!column) {
      column=fit(old,plan.before.t+1);
      for (auto& [i,p] : zeros) add(*column,p.values);
    }
    return issue(plan,k,{plan.after.id(),Phase::expand,me,receiver},{eval(*column,F(receiver))});
  }
  Row finish() {
    require(ready() && column && updated.size() >= 2*plan.after.t+1);
    auto row=fit(updated,2*plan.after.t+1);
    require(eval(row,F(me))==eval(*column,F(me)));
    closed=true;
    old.clear(); zeros.clear(); updated.clear(); column.reset();
    return {plan.after.id(),me,std::move(row)};
  }
};
} // namespace sealed::research
