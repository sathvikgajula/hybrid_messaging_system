#include "bottom_up.hpp"
#include <iostream>
using namespace sealed::research;
namespace {
template<class Fn> void rejects(Fn f) {
  try { f(); } catch (const std::exception&) { return; }
  throw std::runtime_error("expected rejection");
}
struct Team {
  std::vector<Key> keys;
  std::vector<Enrollment> receipts;
  Digest ceremony;
  Team(Key& owner,Index n,Byte tag):ceremony{tag} {
    for (Index i=0;i<n;++i) {
      keys.push_back(Key::generate());
      receipts.push_back(pair(owner,keys.back(),ceremony));
    }
  }
  Key& key(Index i) { return keys.at(i-1); }
  Roster roster(const Key& owner) { return {owner.export_public(),ceremony,receipts}; }
};
std::vector<Row> genesis(const Epoch& e) {
  std::vector<Row> rows;
  for (Index i=1;i<=e.roster.size();++i) rows.push_back({e.id(),i,Poly(2*e.t+1)});
  for (Index i=1;i<=e.roster.size();++i) {
    Contribution local(e.t,Contribution::Kind::genesis);
    for(auto& row:rows) add(row.value,local.row(row.member));
  }
  return rows;
}
// Test-only equality oracle. No reconstruction function is used by the handoff.
F recover(const Epoch& e,const std::vector<Row>& rows) {
  require(rows.size()>e.t);
  Points pts;
  for (auto& r:rows) {
    require(r.epoch==e.id());
    pts.push_back({F(r.member),r.value.front()});
  }
  return interpolate(pts).front();
}
std::vector<Row> churn(const Plan& p,Team& a,Team& b,const std::vector<Row>& rows) {
  std::vector<std::unique_ptr<Handoff>> nodes;
  std::map<Index,Contribution> fresh;
  for (auto d:p.dealers) fresh.try_emplace(d,p.after.t,Contribution::Kind::refresh);
  for(Index j=1;j<=p.after.roster.size();++j) {
    auto& n=*nodes.emplace_back(std::make_unique<Handoff>(p,j));
    require(n.missing(Phase::refresh).size()==p.dealers.size());
    for (auto& [d,poly]:fresh)
      n.accept(issue(p,b.key(d),{p.after.id(),Phase::refresh,d,j},poly.column(j)));
    // Old nodes other than the final t+1 are unavailable. Reverse delivery.
    for(Index i=rows.size();i>=rows.size()-p.before.t;--i) {
      require(!n.ready());
      auto record=reduce(p,rows[i-1],j,a.key(i));
      n.accept(record);
      n.accept(record);
    }
    require(n.ready() && n.missing(Phase::reduce).empty());
  }
  std::vector<Row> result;
  for(Index j=1;j<=nodes.size();++j) {
    for(Index i=1;i<=2*p.after.t+1;++i)
      nodes[j-1]->accept(nodes[i-1]->expand(j,b.key(i)));
    (void)nodes[j-1]->expand(j,b.key(j));
  }
  for(auto& n:nodes) {
    result.push_back(n->finish());
    rejects([&]{n->finish();});
  }
  return result;
}
void rotation() {
  auto owner=Key::generate();
  Team a(owner,7,1), b(owner,8,2), c(owner,7,3);
  Epoch e{a.roster(owner),12,2,{17}};
  auto r=genesis(e);
  Plan p(e,b.roster(owner),{2,3,4});
  Plan next(p.after,c.roster(owner),{1,2,7});
  rejects([&]{Handoff premature(p,1);});
  auto certify=[](Plan& plan,Team& old,Team& fresh) {
    for(Index i=1;i<=plan.before.roster.size()-plan.before.t;++i)
      plan.accept(plan.sign(Side::source,i,old.key(i)));
    auto first=plan.sign(Side::successor,1,fresh.key(1));
    plan.accept(first); plan.accept(first);
    for(Index i=2;i<=plan.after.roster.size()-plan.after.t;++i) {
      require(!plan.approved());
      plan.accept(plan.sign(Side::successor,i,fresh.key(i)));
    }
    require(plan.approved());
  };
  certify(p,a,b);
  certify(next,b,c);
  auto stale=p.sign(Side::successor,1,b.key(1));
  stale.side=Side::source;
  rejects([&]{next.accept(stale);});
  auto s=churn(p,a,b,r);
  auto u=churn(next,b,c,s);
  require(recover(e,{r[0],r[2],r[4]})==recover(next.after,{u[1],u[3],u[5]}));
  require(r[0].value!=s[0].value);
  rejects([&]{recover(e,{r[0],r[1],s[2]});});
  rejects([&]{reduce(next,r[0],1,a.key(1));});
  rejects([&]{Plan bad(e,b.roster(owner),{1,2});});
  auto x=reduce(p,r[0],1,a.key(1));
  Handoff h(p,1);
  rejects([&]{h.finish();});
  rejects([&]{Handoff(next,1).accept(x);});
  rejects([&]{Handoff(p,2).accept(x);});
  auto bad=x;
  bad.values[0]=bad.values[0]+F(1);
  rejects([&]{h.accept(bad);});
  require(!h.evidence());
  h.accept(x);
  auto y=issue(p,a.key(1),x.receipt.slot,bad.values);
  rejects([&]{h.accept(y);});
  require(h.evidence() && proves_conflict(p,*h.evidence()));
  auto forged=*h.evidence(); forged.a.signature[0]^=1;
  require(!proves_conflict(p,forged));
  rejects([&]{h.accept(x);});
  b.receipts[1]=b.receipts[0];
  rejects([&]{b.roster(owner);});
  a.receipts[0].possession[0]^=1;
  rejects([&]{a.roster(owner);});
  rejects([&]{c.roster(Key::generate());});
  std::cout<<"two asynchronous handoffs, churn, replay and signed conflict checks passed\n";
}
void tracing() {
  using namespace sealed::research::bottom_up;
  auto owner=Key::generate();
  Team team(owner,6,4);
  auto r=team.roster(owner);
  Points pts;
  Poly trace;
  for (Index i=1;i<=r.size();++i) {
    auto p=derive(r,i,team.key(i));
    trace.push_back(p.x); pts.push_back(p);
  }
  rejects([&]{derive(r,1,team.key(2));});
  auto secret=F::random();
  auto pub=share(r,4,secret,pts);
  require(reconstruct(pub,{pts[0],pts[1],pts[3],pts[5]})==secret);
  require(reconstruct(pub,{pts[2],pts[3],pts[4],pts[5]})==secret);
  rejects([&]{reconstruct(pub,{pts[0],pts[1],pts[2]});});
  rejects([&]{reconstruct(pub,{pts[0],pts[1],pts[2],pts[0]});});
  for (auto hidden:std::vector<std::vector<Index>>{{5},{2,6},{1,3,4}}) {
    Oracle box=[&](Points inputs) {
      for(auto i:hidden) inputs.push_back(pts.at(i-1));
      return reconstruct(pub,inputs);
    };
    auto f=hidden.size();
    auto samples=probe(pub,trace,f,7,box);
    require(identify(pub,trace,f,samples,0)==hidden);
    samples[1].z=samples[1].z+F(1);
    require(identify(pub,trace,f,samples,1)==hidden);
    rejects([&]{identify(pub,trace,f,samples,0);});
    samples[0]=samples[1];
    rejects([&]{identify(pub,trace,f,samples,1);});
  }
  rejects([&]{probe(pub,trace,4,7,[&](auto&){return secret;});});
  rejects([&]{probe(pub,trace,2,7,[&](auto&){return secret;});});
  std::cout<<"bottom-up recovery and oracle tracing for f=1,2,3 passed\n";
}
}
int main() try { rotation(); tracing(); }
catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
