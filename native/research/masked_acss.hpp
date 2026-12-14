#pragma once
#include "optimistic.hpp"

// Hu et al. 2025/880, Section IV. Explicit coefficient commitments in the
// existing classical test group. All private deliveries require paired channels.
namespace sealed::research::acss {
using namespace fast;
using Coeff=std::vector<Group>;
inline F hash(View data) {
  std::array<Byte,66> enc{};
  auto h=crypto::sha384(data);
  std::copy(h.begin(),h.end(),enc.end()-48);
  return F::decode(enc);
}
inline Poly polynomial(Index t,const F& y) {
  Poly p{y};
  for (Index k=0;k<t;++k) p.push_back(F::random());
  return p;
}
inline Coeff publish(const Poly& p) {
  Coeff c;
  for (auto& a:p) c.push_back(Group::commit(a));
  return c;
}
inline Group evaluate(const Coeff& c,Index i) {
  Group y;
  for (auto k=c.rbegin();k!=c.rend();++k) y=y.power(F(i)).times(*k);
  return y;
}
inline Bytes domain(const Round& r,Index dealer,Index target) {
  Bytes b;
  append(b,label("sealed.wpACSS.prf.v1"));
  append(b,r.id); codec::append_u64(b,dealer); codec::append_u64(b,target);
  return b;
}
struct Partial { Group value,a,b; F response; };
inline F challenge(View context,const Group& key,const Group& y,const Group& a,const Group& b) {
  Bytes msg;
  append(msg,label("sealed.research.dleq.v1")); append(msg,context);
  for (auto& g:{key,y,a,b}) append(msg,g.bytes());
  return hash(msg);
}
// Equality of discrete logs binds the DPRF evaluation to a certified key share.
inline Partial contribute(View context,const F& key) {
  auto h=Group::base(context);
  auto w=F::random();
  auto a=Group::commit(w),b=h.power(w),y=h.power(key);
  return {y,a,b,w+challenge(context,Group::commit(key),y,a,b)*key};
}
inline void verify_partial(View context,const Group& key,const Partial& p) {
  auto e=challenge(context,key,p.value,p.a,p.b);
  require(Group::commit(p.response)==p.a.times(key.power(e)) &&
          Group::base(context).power(p.response)==p.b.times(p.value.power(e)));
}
inline F mask(View context,const Group& y) {
  Bytes b; append(b,label("sealed.wpACSS.mask.v1")); append(b,context); append(b,y.bytes());
  return hash(b);
}
struct Public {
  Digest round;
  Index dealer;
  Coeff s,key;
  std::vector<Coeff> phi,repair;
  Signature signature;
  Digest digest() const {
    Bytes b;
    append(b,round); codec::append_u64(b,dealer);
    auto add=[&](const Coeff& v) {
      codec::append_u64(b,v.size());
      for (auto& x:v) append(b,x.bytes());
    };
    add(s); add(key);
    codec::append_u64(b,phi.size());
    for (auto& row:phi) add(row);
    for (auto& row:repair) add(row);
    return crypto::sha256(b);
  }
};
inline auto dealer_tag() { return label("sealed.acss.dealer.v1"); }
inline void verify_public(const Round& r,const Vector& parent,const Public& p) {
  auto t=r.target.t,n=r.target.roster.size();
  require(!r.initial && p.round==r.id && p.s.size()==t+1 && p.key.size()==t+1 &&
          p.phi.size()==(n+t-1)/t && p.repair.size()==n && p.s.front()==parent.at(p.dealer) &&
          p.key.front()!=Group{} && p.s.back()!=Group{} && p.key.back()!=Group{});
  for (auto& row:p.phi) require(row.size()==t+1);
  // A separate point-zero mask makes recovery possible even if a dealer
  // committed to a block inconsistent with the hash of its DPRF output.
  for (Index j=1;j<=n;++j) {
    const auto& row=p.repair[j-1];
    require(row.size()==t+1 && row.back()!=Group{} && evaluate(row,j)==Group{});
  }
  require(crypto::VerificationKey::import_raw(r.source.roster.key(p.dealer)).verify(
          p.digest(),dealer_tag(),p.signature));
}
struct Private {
  Index recipient;
  Digest instance;
  F s,key;
  Poly phi,repair;
};
inline void validate(const Round& r,const Public& p,const Private& part,Index me) {
  (void)r.target.roster.key(me);
  require(p.round==r.id && part.instance==p.digest() && part.recipient==me &&
          part.phi.size()==p.phi.size() && part.repair.size()==p.repair.size() &&
           Group::commit(part.s)==evaluate(p.s,me) &&
          Group::commit(part.key)==evaluate(p.key,me));
  for (Index i=0;i<p.phi.size();++i) require(Group::commit(part.phi[i])==evaluate(p.phi[i],me));
  for (Index i=0;i<p.repair.size();++i) require(Group::commit(part.repair[i])==evaluate(p.repair[i],me));
}
class Dealing {
  std::vector<Private> slots;
 public:
  Public pub;
  Dealing(const Round& r,const Share& old,const Key& signer) {
    require(!r.initial && old.epoch==r.source.id() &&
            r.source.roster.key(old.owner)==signer.export_public());
    auto t=r.target.t,n=r.target.roster.size();
    auto s=polynomial(t,old.value),key=polynomial(t,F::random());
    pub.round=r.id; pub.dealer=old.owner;
    pub.s=publish(s); pub.key=publish(key);
    std::vector<Poly> masks;
    for (Index first=1;first<=n;first+=t) {
      // Each block has at most t receivers. Complete to t+1 points with
      // independent fillers so the mask polynomial still has fresh entropy.
      Points points{{F(),F::random()}};
      for (Index j=first;j<first+t;++j) {
        auto ctx=domain(r,old.owner,j);
        points.push_back({F(j),mask(ctx,Group::base(ctx).power(key[0]))});
      }
      masks.push_back(interpolate(points));
      pub.phi.push_back(publish(masks.back()));
    }
    // Independent random degree-t masks rho_j(X) with rho_j(j)=0.
    // Reusing one mask across targets would disclose additional evaluations.
    std::vector<Poly> repair;
    for (Index j=1;j<=n;++j) {
      auto rho=polynomial(t,F());
      rho.front()=F()-eval(rho,F(j));
      pub.repair.push_back(publish(rho));
      repair.push_back(std::move(rho));
    }
    auto id=pub.digest();
    pub.signature=signer.sign(id,dealer_tag());
    for (Index i=1;i<=n;++i) {
      Private part{i,id,eval(s,F(i)),eval(key,F(i)),{},{}};
      for (auto& row:masks) part.phi.push_back(eval(row,F(i)));
      for (auto& row:repair) part.repair.push_back(eval(row,F(i)));
      slots.push_back(std::move(part));
    }
  }
  const Private& for_peer(Index i) const { return slots.at(i-1); }
};
struct Ack { Index signer; Signature signature; };
inline auto availability() { return label("sealed.acss.available.v1"); }
// Keep one of these per recipient and parent. A live recipient acknowledges
// one transcript per dealer and retains its validated private delivery.
class Storage {
  const Round r;
  const Index me;
  const Vector parent;
  std::map<Index,Private> parts;
 public:
  Storage(const Round& round,Index i,const Vector& v):r(round),me(i),parent(v) {}
  Storage(const Storage&)=delete;
  Ack store(const Public& p,const Private& v,const Key& key) {
    verify_public(r,parent,p);
    validate(r,p,v,me);
    require(key.export_public()==r.target.roster.key(me) && parts.emplace(p.dealer,v).second);
    return {me,key.sign(p.digest(),availability())};
  }
  const Private& get(Index dealer) const { return parts.at(dealer); }
};
struct Certificate {
  Public pub;
  std::vector<Ack> acks;
  void verify(const Round& r,const Vector& parent) const {
    verify_public(r,parent,pub);
    const auto& roster=r.target.roster;
    require(acks.size()>=roster.size()-r.target.t && acks.size()<=roster.size());
    std::set<Index> seen;
    auto id=pub.digest();
    for (auto& ack:acks) require(seen.insert(ack.signer).second &&
      crypto::VerificationKey::import_raw(roster.key(ack.signer)).verify(id,availability(),ack.signature));
  }
};
struct Call { Index receiver; Digest instance; Signature signature; };
inline auto call_tag() { return label("sealed.acss.call.v1"); }
inline Call request(const Round& r,const Public& p,Index me,const Key& key) {
  require(key.export_public()==r.target.roster.key(me) && p.round==r.id);
  return {me,p.digest(),key.sign(p.digest(),call_tag())};
}
struct Help { Index helper,receiver; Digest instance; F blinded,alternate; Partial prf; };
// Only deliver HELP over the existing authenticated D2b route to receiver.
// Never transmit an unmasked share or the DPRF key itself.
inline Help help(const Round& r,const Public& p,const Private& v,const Call& q) {
  require(q.instance==p.digest() && crypto::VerificationKey::import_raw(
          r.target.roster.key(q.receiver)).verify(q.instance,call_tag(),q.signature));
  validate(r,p,v,v.recipient);
  auto k=(q.receiver-1)/r.target.t;
  return {v.recipient,q.receiver,q.instance,v.s+v.phi.at(k),v.s+v.repair.at(q.receiver-1),
          contribute(domain(r,p.dealer,q.receiver),v.key)};
}
class Recover {
  const Round r;
  const Public p;
  const Index me;
  Points blinded,alternate;
  Vector partial;
 public:
  Recover(const Round& round,const Vector& parent,const Certificate& cert,Index i)
      :r(round),p(cert.pub),me(i) {
    cert.verify(r,parent); (void)r.target.roster.key(me);
  }
  void accept(const Help& h,const Digest& authenticated_sender) {
    require(h.instance==p.digest() && h.receiver==me && h.helper!=me &&
            direct::derive_device_id(r.target.roster.key(h.helper))==authenticated_sender &&
            !partial.contains(h.helper));
    auto k=(me-1)/r.target.t;
    require(Group::commit(h.blinded)==evaluate(p.s,h.helper).times(evaluate(p.phi.at(k),h.helper)));
    require(Group::commit(h.alternate)==evaluate(p.s,h.helper).times(evaluate(p.repair.at(me-1),h.helper)));
    verify_partial(domain(r,p.dealer,me),evaluate(p.key,h.helper),h.prf);
    partial.emplace(h.helper,h.prf.value);
    blinded.push_back({F(h.helper),h.blinded});
    alternate.push_back({F(h.helper),h.alternate});
  }
  F finish(bool* inconsistent_block=nullptr) const {
    require(partial.size()>r.target.t);
    auto clear=eval(interpolate(blinded),F(me))-mask(domain(r,p.dealer,me),at(partial,0));
    auto expected=evaluate(p.s,me);
    bool inconsistent=Group::commit(clear)!=expected;
    if (inconsistent) clear=eval(interpolate(alternate),F(me));
    require(Group::commit(clear)==expected);
    if (inconsistent_block) *inconsistent_block=inconsistent;
    return clear;
  }
};
} // namespace sealed::research::acss
