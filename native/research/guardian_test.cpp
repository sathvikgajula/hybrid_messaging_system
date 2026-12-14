#include "nitbuss.hpp"
#include "projection.hpp"
#include "new_commitments.hpp"
#include "test_team.hpp"
#include <iostream>

namespace {
void general_access() {
  using namespace projection;
  // Any two of three family, one neighbor, and an independent token.
  Value secret{147,23};
  auto d=projection::share(5,{27,29,30},secret);
  for (Mask a=1;a<32;++a) {
    auto value=reconstruct(d.project(a,size(a)));
    bool authorized=(a&24)==24 && size(a&7)>=2;
    require(authorized?value==secret:!value);
  }
  auto evidence=d.tk.trace(2,3,[&](const Projection& extra) {
    auto p=d.project(3,2+extra.size());
    p.insert(p.end(),extra.begin(),extra.end());
    return reconstruct(p).value_or(Value{random_word(),random_word()});
  });
  require(evidence.member<=1 && d.vk.verify(evidence));
  evidence.member=3;
  require(!d.vk.verify(evidence));
  rejects([&]{ (void)projection::share(5,{3,7},secret); });
}
void trace_test() {
  auto owner=Key::generate();
  Team team(owner,5,7);
  auto r=team.roster(owner);
  Points pts;
  for (Index i=1;i<=5;++i) pts.push_back(bottom_up::derive(r,i,team.key(i)));
  auto p=nit::backup(r,4,owner,pts);
  require(nit::restore(p,{pts[0],pts[1],pts[3],pts[4]},r).export_public()==owner.export_public());
  rejects([&]{ (void)nit::restore(p,{pts[0],pts[1],pts[2]},r); });
  std::vector<nit::Receipt> receipts;
  for (Index i=1;i<=5;++i) receipts.push_back(nit::enroll(p,r,i,team.key(i)));
  nit::Registry registry(p,r,receipts);
  auto altered=p;
  altered.auxiliary[0].y=F();
  rejects([&]{ nit::Registry bad(altered,r,receipts); });
  std::swap(receipts[0],receipts[1]);
  rejects([&]{ nit::Registry bad(p,r,receipts); });
  Index calls=0;
  auto proof=registry.trace(3,1,[&](Points a) {
    a.insert(a.end(),{pts[4],pts[0],pts[2]});
    auto y=bottom_up::reconstruct(p,a);
    return ++calls==2?y+F(1):y;
  });
  require(proof.size()==3 && proof[0].member==1 && proof[1].member==3 && proof[2].member==5);
  registry.verify(proof);
  rejects([&]{ registry.verify({proof[0],proof[0]}); });
  rejects([&]{ registry.verify({{2,proof[0].root}}); });
  rejects([&]{ registry.verify({{2,pts[1].x+F(1)}}); });
  rejects([&]{ (void)registry.trace(1,0,[](const Points&){return F(7);}); });
  // Explicit limit of the relation. A party that retained x can open it too.
  registry.verify({{2,pts[1].x}});
  rejects([&]{ (void)nit::decode({{F(1),F(4)},{F(2),F(1)},{F(3),F(5)}},1,0); });
}
using namespace sealed::research::fast;
std::vector<Share> simulate(const Round& r,Team& old,Team& next,const std::vector<Share>& previous) {
  auto n=r.target.roster.size(),m=r.source.roster.size();
  Choice selected;
  auto count=r.initial?m-r.source.t:r.source.t+1;
  for (Index i=m;i>m-count;--i) selected.insert(i);
  std::vector<Recipient> nodes;
  for (Index j=1;j<=n;++j) nodes.emplace_back(r,j);
  std::map<Index,Digest> roots;
  std::vector<Auxiliary> openings;
  Index bytes=0;
  for (Index i=m;i;--i) {
    auto prior=previous.empty()?nullptr:&previous.at(i-1);
    Dealer dealer(r,i,old.key(i),prior);
    for (Index j=1;j<=n;++j) {
      auto b=fast::encode(dealer.send(j));
      bytes+=b.size();
      auto v=fast::decode(r,b);
      if (!r.initial && selected.contains(i)) {
        if (j==1) roots.emplace(i,fast::verify(r,v));
        if (j<=r.target.t+1) openings.push_back(disclose(v));
      }
      auto& node=nodes[j-1];
      if (i==m && j==1) {
        rejects([&]{ nodes[1].accept(v); });
        b[38]^=1;
        rejects([&]{ node.accept(fast::decode(r,b)); });
        b.pop_back();
        rejects([&]{ (void)fast::decode(r,b); });
        auto bad=v;
        bad.path[0][0]^=1;
        rejects([&]{ node.accept(bad); });
        bad.round={};
        rejects([&]{ node.accept(bad); });
        auto q=node.request(i,next.key(j));
        auto wrong=q; wrong.recipient=2;
        rejects([&]{ (void)dealer.repair(r,wrong); });
        node.accept(dealer.repair(r,q));
        rejects([&]{ (void)dealer.repair(r,q); });
        Dealer fork(r,i,old.key(i),prior);
        require(fast::conflict(r,v,fork.send(j)));
        rejects([&]{ node.accept(fork.send(j)); });
      }
      node.accept(v);
    }
  }
  require(bytes==m*n*(104+32*r.depth()+Signature{}.size()));
  std::vector<Echo> votes;
  for (Index j=1;j<=n;++j) votes.push_back(nodes[j-1].vote(selected,next.key(j)));
  std::vector<Share> out;
  for (auto& node:nodes) {
    node.accept(votes[0]); node.accept(votes[0]);
    rejects([&]{ (void)node.finish(selected); });
    auto bad=votes[1]; bad.set_id[0]^=1;
    rejects([&]{ node.accept(bad); });
    for (Index i=1;i<n-r.target.t;++i) node.accept(votes[i]);
    rejects([&]{ (void)node.finish({}); });
    out.push_back(node.finish(selected));
    rejects([&]{ (void)node.finish(selected); });
  }
  if (!r.initial) {
    Vector parent;
    for (auto& s:previous) if (selected.contains(s.owner)) parent.emplace(s.owner,Group::commit(s.value));
    auto secret=at(parent,0);
    NewCommitments normal(r,secret,parent,roots),fault(r,secret,parent,roots);
    for (Index j=1;j<=r.target.t+1;++j) {
      auto share=out[j-1];
      normal.accept(announce(r,share,next.key(j)));
      if (j==1) share.value=share.value+F(1);
      fault.accept(announce(r,share,next.key(j)));
    }
    auto v=normal.finish();
    require(v && !normal.pessimistic() && !fault.finish() && fault.pessimistic());
    auto bad=openings.front();
    bad.value=Group::commit(F(1));
    rejects([&]{ fault.accept(bad); });
    for (auto& packet:openings) fault.accept(packet);
    require(fault.finish()==v);
    for (auto& s:out) check_local(r,*v,s);
    rejects([&]{check_local(r,*v,previous.front());});
  }
  std::cout<<"epoch "<<r.target.number<<" offers "<<m*n<<" offer bytes "<<bytes<<'\n';
  return out;
}
F inspect(const std::vector<Share>& v,Index t) {
  Points basis;
  for (Index i=0;i<=t;++i) basis.push_back({F(v[i].owner),v[i].value});
  auto poly=interpolate(basis);
  for (auto& x:v) require(eval(poly,F(x.owner))==x.value);
  return poly.front();
}
void handoff(Index n) {
  Key owner=Key::generate();
  Team a(owner,n,1), b(owner,n,2);
  Index t=(n-1)/3;
  Epoch initial{a.roster(owner),0,t,{1}};
  auto shares=simulate(Round::genesis(initial),a,a,{});
  Choice dealers;
  for (Index i=1;i<=t+1;++i) dealers.insert(i);
  Plan p(initial,b.roster(owner),dealers);
  rejects([&]{ (void)Round::handoff(p); });
  for (Index i=1;i<=n-t;++i) {
    p.accept(p.sign(Side::source,i,a.key(i)));
    p.accept(p.sign(Side::successor,i,b.key(i)));
  }
  auto r=Round::handoff(p);
  auto fresh=simulate(r,a,b,shares);
  require(inspect(shares,t)==inspect(fresh,t));
  rejects([&]{ Dealer mixed(r,1,a.key(1),&fresh[0]); });
}
}
int main() {
  trace_test();
  general_access();
  for (auto n:{4,7,10}) handoff(n);
  std::cout<<"guardian-mesh-algebra-ok\n";
}
