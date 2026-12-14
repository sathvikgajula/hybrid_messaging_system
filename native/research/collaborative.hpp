#pragma once
#include "private_enrollment.hpp"

// Dey et al. ePrint 2026/181, CTS Figures 3-4, with the bottom-up public
// auxiliary points from 2025/2089. Synthetic, semi-honest MPC test harness.
// Vector slots model distinct guardian processes on private channels. No
// production process may collect these slots, credentials or guardian keys.
namespace sealed::research::cts {
using enroll::Commitment;
using enroll::Element;
using bottom_up::Public;
using Secret=std::vector<F>;
class Circuit {
  const Index n,t;
  Poly weights;
 public:
  Circuit(Index members,Index privacy):n(members),t(privacy) {
    require(t && 2*t<n && n<=12);
    for (Index i=1;i<=n;++i) {
      F w(1);
      for (Index j=1;j<=n;++j) if (i!=j) w=w*(F(j)/(F(j)-F(i)));
      weights.push_back(w);
    }
  }
  Secret input(const F& x) const {
    Poly p{x};
    for (Index i=0;i<t;++i) p.push_back(F::random());
    Secret v;
    for (Index i=1;i<=n;++i) v.push_back(eval(p,F(i)));
    return v;
  }
  Secret plus(Secret a,const Secret& b) const {
    require(a.size()==n && b.size()==n);
    add(a,b);
    return a;
  }
  Secret random() const {
    Secret sum(n);
    for (Index i=0;i<n;++i) add(sum,input(F::random()));
    return sum;
  }
  // BGW degree reduction after local products. Each process reshares only
  // its weighted product, never the interpolated value.
  Secret multiply(const Secret& a,const Secret& b) const {
    require(a.size()==n && b.size()==n);
    Secret sum(n);
    for (Index i=0;i<n;++i) add(sum,input(weights[i]*a[i]*b[i]));
    return sum;
  }
  F deliver(const Secret& v) const {
    require(v.size()==n);
    F result;
    for (Index i=0;i<n;++i) result=result+weights[i]*v[i];
    return result;
  }
  F evaluate_for_recipient(const std::vector<Secret>& p,const Secret& x) const {
    require(!p.empty());
    auto y=p.back();
    for (Index i=p.size()-1;i;--i) y=plus(multiply(y,x),p[i-1]);
    return deliver(y);
  }
};
using Id=std::array<Byte,48>;
struct Credential { Index member; F u,d; };
struct Evidence { Index member; F x,d; };
using Proof=std::vector<Evidence>;
inline F image(const Digest& id,const F& root) {
  auto h=nit::image(id,root);
  std::array<Byte,66> b{};
  std::copy(h.begin(),h.end(),b.end()-48);
  auto u=F::decode(b);
  require(u!=F());
  return u;
}
inline Id identifier(const Digest& id,const F& u,const F& d) {
  Bytes b;
  append(b,label("sealed.ctss.credential.v1")); append(b,id);
  std::array<Byte,66> enc{};
  u.encode(enc); append(b,enc); d.encode(enc); append(b,enc);
  return crypto::sha384(b);
}
struct Receipt { Commitment commitment; Id id; Signature signature; };
inline Bytes registration(const Digest& domain,const Commitment& c,const Id& id) {
  Bytes m; append(m,domain); append(m,c.C); append(m,id); return m;
}
inline auto tag() { return label("sealed.ctss.credential.v1"); }
struct Bulletin {
  Public pub;
  F d;
  std::vector<Receipt> entries;
  Digest context() const {
    Bytes data;
    append(data,nit::statement(pub));
    std::array<Byte,66> enc{}; d.encode(enc); append(data,enc);
    return crypto::sha256(data);
  }
};
struct Local { Point share; Credential credential; };
class Registry {
  const Bulletin board;
  const Digest domain;
  std::map<Id,Index> ids;
 public:
  Registry(const Bulletin& b,const Roster& r,const Element& pin)
    :board(b),domain(b.context()) {
    require(b.pub.roster==r.id() && b.pub.members==r.size() && b.entries.size()==r.size());
    std::set<Element> unique;
    for (Index i=1;i<=r.size();++i) {
      auto& rec=b.entries.at(i-1);
      auto& c=rec.commitment;
      enroll::verify(r,b.pub.threshold,pin,c);
      require(c.member==i && unique.insert(c.C).second && ids.emplace(rec.id,i).second &&
         crypto::VerificationKey::import_raw(r.key(i)).verify(registration(domain,c,rec.id),
                                                            tag(),rec.signature));
    }
  }
  // Public verification needs no q, credential set, device key or owner.
  void verify(const Proof& proof) const {
    require(!proof.empty() && proof.size()<board.pub.threshold);
    Index prior=0;
    for (auto& item:proof) {
      require(item.member>prior && item.x!=F());
      auto id=identifier(domain,image(domain,item.x),item.d);
      require(ids.at(id)==item.member);
      prior=item.member;
    }
  }
  Proof trace(const std::vector<Credential>& collaborators,Index hidden,Index errors,
              const bottom_up::Oracle& box) const {
    auto k=board.pub.threshold;
    require(collaborators.size()==k && hidden && hidden<k && hidden<=10 && errors<=8);
    Points samples{{F(),board.d}};
    std::set<Index> seen;
    for (auto& c:collaborators) {
      require(c.u!=F() && seen.insert(c.member).second &&
              ids.at(identifier(domain,c.u,c.d))==c.member);
      samples.push_back({c.u,c.d});
    }
    auto q=interpolate(samples);
    require(q.back()!=F());
    auto probes=bottom_up::probe(board.pub,{},hidden,hidden+2*errors+2,box);
    Poly roots;
    nit::split(nit::monic(nit::decode(probes,hidden,errors)),roots);
    Proof result;
    for (auto& x:roots) {
      auto u=image(domain,x),d=eval(q,u);
      result.push_back({ids.at(identifier(domain,u,d)),x,d});
    }
    std::sort(result.begin(),result.end(),[](auto& a,auto& b){return a.member<b.member;});
    require(result.size()==hidden);
    verify(result);
    return result;
  }
};

// Owner-facing reconstruction output is the constant only. Invert each
// shared denominator by opening its product with an independent random mask.
// Caller supplies only the chosen guardians via private MPC input channels.
inline F recover(const Public& pub,const Circuit& mpc,const std::vector<Local>& guardians) {
  bottom_up::check(pub);
  require(guardians.size()==pub.threshold);
  std::vector<Secret> xs,ys;
  for (auto& a:pub.auxiliary) { xs.push_back(mpc.input(a.x)); ys.push_back(mpc.input(a.y)); }
  for (auto& local:guardians) {
    xs.push_back(mpc.input(local.share.x));
    ys.push_back(mpc.input(local.share.y));
  }
  auto sum=mpc.input(F());
  for (Index i=0;i<xs.size();++i) {
    auto num=ys[i],den=mpc.input(F(1));
    for (Index j=0;j<xs.size();++j) if (i!=j) {
      num=mpc.multiply(num,xs[j]);
      auto diff=xs[j];
      for (Index k=0;k<diff.size();++k) diff[k]=diff[k]-xs[i][k];
      den=mpc.multiply(den,diff);
    }
    auto random=mpc.random();
    auto masked=mpc.deliver(mpc.multiply(den,random));
    require(masked!=F());
    for (auto& x:random) x=x/masked;
    sum=mpc.plus(sum,mpc.multiply(num,random));
  }
  return mpc.deliver(sum);
}

// Test scheduler. Owner-facing output is only the signed Bulletin. A guardian
// receives exactly its own y and d_i over the modeled private output channels.
class Ceremony {
  const Roster roster;
  const Index k;
  const Element pinned;
  const Circuit mpc;
  std::vector<Secret> p,q;
  std::set<Index> inputs;
  Bulletin board;
  bool done=false;
 public:
  Ceremony(const Roster& r,Index threshold,Index privacy,const Element& pin,const F& synthetic)
    :roster(r),k(threshold),pinned(pin),mpc(r.size(),privacy),
     board{{r.id(),r.size(),k,{}},F(),{}} {
    require(k>=2 && k<=r.size() && privacy<k);
    p.push_back(mpc.input(synthetic));
    for (Index i=0;i<r.size();++i) p.push_back(mpc.random());
    for (Index i=0;i<=k;++i) q.push_back(mpc.random());
    board.d=mpc.deliver(q[0]);
    require(board.d!=synthetic);
    // Guardian coordinates come from nonzero canonical Ristretto scalars.
    // Helpers have bit 512 set so these domains are disjoint by construction.
    for (Index i=0;i<r.size()+1-k;++i) {
      std::array<Byte,66> b{}; b[1]=1; b.back()=static_cast<Byte>(i);
      auto x=F::decode(b);
      board.pub.auxiliary.push_back({x,mpc.evaluate_for_recipient(p,mpc.input(x))});
    }
  }
  // This method models the guardian's local computation and private send.
  Local participate(const enroll::Guardian& g,const Commitment& c,const Key& key) {
    require(!done && key.export_public()==roster.key(c.member) && !inputs.contains(c.member));
    enroll::verify(roster,k,pinned,c);
    auto x=g.local(c);
    auto domain=board.context();
    auto u=image(domain,x);
    auto y=mpc.evaluate_for_recipient(p,mpc.input(x));
    auto d=mpc.evaluate_for_recipient(q,mpc.input(u));
    auto id=identifier(domain,u,d);
    board.entries.push_back({c,id,key.sign(registration(domain,c,id),tag())});
    inputs.insert(c.member);
    return {{x,y},{c.member,u,d}};
  }
  Bulletin publish() {
    require(!done && inputs.size()==roster.size());
    done=true;
    std::sort(board.entries.begin(),board.entries.end(),[](auto& a,auto& b){
      return a.commitment.member<b.commitment.member;
    });
    inputs.clear(); p.clear(); q.clear();
    return board;
  }
};
} // namespace sealed::research::cts
