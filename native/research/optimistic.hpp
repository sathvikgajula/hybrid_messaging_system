#pragma once
#include "commitment.hpp"
#include <bit>

// Hu et al., ePrint 2025/880, scalar transfer and transparent vector openings.
// Isolated data plane. Merkle membership alone cannot validate a polynomial or
// link its constant to an old share. Never promote a quorum here to an ACSS proof.
namespace sealed::research::fast {
struct Share { Digest epoch; Index owner; F value; };
class Round {
  Round(const Epoch& old,const Epoch& next,bool init):source(old),target(next),initial(init) {
    Bytes b{static_cast<Byte>(init)};
    append(b,source.id()); append(b,target.id());
    id=crypto::sha256(b);
  }
 public:
  const Epoch source,target;
  const bool initial;
  Digest id;
  static Round genesis(const Epoch& e) {
    require(e.number==0);
    return Round(e,e,true);
  }
  static Round handoff(const Plan& p) {
    require(p.approved());
    return Round(p.before,p.after,false);
  }
  Index depth() const { return std::bit_width(target.roster.size()-1); }
};
struct Offer {
  Digest round;
  Index from,to;
  F value;
  std::vector<Digest> path;
  Signature signature;
};
inline Bytes encode(const Offer& v) {
  require(v.path.size()<=5 && v.from && v.from<=32 && v.to && v.to<=32);
  Bytes b{'S','D','P','1'};
  append(b,v.round);
  b.push_back(static_cast<Byte>(v.from)); b.push_back(static_cast<Byte>(v.to));
  std::array<Byte,66> scalar{};
  v.value.encode(scalar);
  append(b,scalar);
  for (auto& h:v.path) append(b,h);
  append(b,v.signature);
  return b;
}
inline Offer decode(const Round& r,View b) {
  Offer v;
  require(b.size()==104+32*r.depth()+v.signature.size() && crypto::ct_equal(b.first(4),label("SDP1")));
  std::copy_n(b.begin()+4,32,v.round.begin());
  require(v.round==r.id);
  v.from=b[36]; v.to=b[37];
  (void)r.source.roster.key(v.from);
  (void)r.target.roster.key(v.to);
  v.value=F::decode(b.subspan(38,66));
  v.path.resize(r.depth());
  for (Index i=0;i<r.depth();++i) std::copy_n(b.begin()+104+32*i,32,v.path[i].begin());
  std::copy_n(b.end()-v.signature.size(),v.signature.size(),v.signature.begin());
  return v;
}
inline Digest leaf(const Digest& id,Index from,Index to,const Group& y) {
  Bytes b{0};
  append(b,id); codec::append_u64(b,from); codec::append_u64(b,to);
  append(b,y.bytes());
  return crypto::sha256(b);
}
inline Digest fork_hash(const Digest& l,const Digest& r) {
  Bytes b{1}; append(b,l); append(b,r);
  return crypto::sha256(b);
}
inline Bytes commitment(const Round& r,Index i,const Digest& root) {
  Bytes b;
  append(b,r.id); codec::append_u64(b,i); append(b,root);
  return b;
}
inline auto domain() { return label("sealed.research.scalar-tree.v1"); }
struct Repair { Digest round; Index dealer,recipient; Signature signature; };
inline Bytes missing(const Digest& id,Index i,Index j) {
  Bytes b;
  append(b,id); codec::append_u64(b,i); codec::append_u64(b,j);
  return b;
}
inline auto repair_domain() { return label("sealed.research.scalar-repair.v1"); }

// Generate once for each (round, dealer). Retain the exact openings until finality.
class Dealer {
  std::vector<Offer> offers;
  std::set<Index> repaired;
 public:
  Dealer(const Round& r,Index i,const Key& key,const Share* previous=nullptr) {
    require(r.source.roster.key(i)==key.export_public() && r.initial==(previous==nullptr));
    if (previous) require(previous->owner==i && previous->epoch==r.source.id());
    Poly f{previous?previous->value:F::random()};
    for (Index k=0;k<r.target.t;++k) f.push_back(F::random());
    const Index n=r.target.roster.size(), width=std::bit_ceil(n);
    std::vector<Digest> tree(2*width);
    for (Index j=1;j<=n;++j) {
      auto y=eval(f,F(j));
      tree[width+j-1]=leaf(r.id,i,j,Group::commit(y));
      offers.push_back({r.id,i,j,y,{},{}});
    }
    for (Index k=width-1;k;k--) tree[k]=fork_hash(tree[2*k],tree[2*k+1]);
    auto sig=key.sign(commitment(r,i,tree[1]),domain());
    for (auto& v:offers) {
      v.signature=sig;
      for (Index pos=width+v.to-1;pos>1;pos/=2) v.path.push_back(tree[pos^1]);
    }
  }
  const Offer& send(Index j) const { return offers.at(j-1); }
  // Caller sends only via the authenticated channel to q.recipient.
  const Offer& repair(const Round& r,const Repair& q) {
    const auto& v=send(q.recipient);
    require(v.round==q.round && q.round==r.id && v.from==q.dealer &&
        crypto::VerificationKey::import_raw(r.target.roster.key(v.to)).verify(
        missing(r.id,v.from,v.to),repair_domain(),q.signature) && repaired.insert(v.to).second);
    return v;
  }
};
struct Auxiliary {
  Digest round;
  Index from,to;
  Group value;
  std::vector<Digest> path;
  Signature signature;
};
inline Auxiliary disclose(const Offer& v) {
  return {v.round,v.from,v.to,Group::commit(v.value),v.path,v.signature};
}
inline Digest verify(const Round& r,const Auxiliary& v) {
  require(v.round==r.id && v.path.size()==r.depth());
  (void)r.target.roster.key(v.to);
  auto h=leaf(r.id,v.from,v.to,v.value);
  Index pos=v.to-1;
  for (auto& sibling:v.path) {
    h=(pos&1)?fork_hash(sibling,h):fork_hash(h,sibling);
    pos/=2;
  }
  require(crypto::VerificationKey::import_raw(r.source.roster.key(v.from)).verify(
    commitment(r,v.from,h),domain(),v.signature));
  return h;
}
inline Digest verify(const Round& r,const Offer& v) { return verify(r,disclose(v)); }
inline bool conflict(const Round& r,const Offer& a,const Offer& b) {
  return a.from==b.from && verify(r,a)!=verify(r,b);
}
using Choice=std::set<Index>;
struct Echo { Digest set_id; Index voter; Signature signature; };
inline auto echo_domain() { return label("sealed.research.scalar-choice.v1"); }

class Recipient {
  const Round round;
  const Index me;
  std::map<Index,std::pair<Digest,F>> received;
  std::optional<Digest> voted;
  std::set<Index> echoes;
  bool done=false;
  Digest selection(const Choice& selected) const {
    require(selected.size()==(round.initial?round.source.roster.size()-round.source.t:round.source.t+1));
    Bytes b;
    append(b,round.id);
    for (Index i:selected) {
      codec::append_u64(b,i);
      append(b,received.at(i).first);
    }
    return crypto::sha256(b);
  }
 public:
  Recipient(const Round& r,Index j):round(r),me(j) { (void)r.target.roster.key(j); }
  Repair request(Index i,const Key& key) const {
    (void)round.source.roster.key(i);
    require(!done && !received.contains(i) && key.export_public()==round.target.roster.key(me));
    return {round.id,i,me,key.sign(missing(round.id,i,me),repair_domain())};
  }
  void accept(const Offer& v) {
    require(!done && v.to==me);
    auto root=verify(round,v);
    auto [it,added]=received.try_emplace(v.from,root,v.value);
    require(added || (it->second.first==root && it->second.second==v.value));
  }
  // A common proposal is external. Never choose the first arrivals locally.
  Echo vote(const Choice& selected,const Key& key) {
    require(!done && !voted && key.export_public()==round.target.roster.key(me));
    voted=selection(selected);
    return {*voted,me,key.sign(*voted,echo_domain())};
  }
  void accept(const Echo& e) {
    require(!done && voted && *voted==e.set_id &&
      crypto::VerificationKey::import_raw(round.target.roster.key(e.voter)).verify(
        e.set_id,echo_domain(),e.signature));
    echoes.insert(e.voter);
  }
  Share finish(const Choice& selected) {
    require(!done && voted && echoes.size()>=round.target.roster.size()-round.target.t &&
            *voted==selection(selected));
    F sum;
    for (auto i:selected) {
      F weight(1);
      if (!round.initial) for (auto k:selected) if (k!=i) weight=weight*(F(k)/(F(k)-F(i)));
      sum=sum+weight*received.at(i).second;
    }
    done=true;
    received.clear();
    return {round.target.id(),me,sum};
  }
};
} // namespace sealed::research::fast
