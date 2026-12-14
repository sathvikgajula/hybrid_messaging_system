#include "mvba.hpp"
#include "test_team.hpp"
#include <iostream>
#include <deque>
#include <random>
using namespace sealed::research::acss;
namespace {
struct Fixture {
  Key owner=Key::generate();
  Team a,b;
  Index t,n;
  Epoch before;
  Plan plan;
  Vector parent;
  F secret=F::random();
  std::vector<Share> old;
  Fixture(Index faults):a(owner,3*faults+1,1),b(owner,3*faults+1,2),
    t(faults),n(3*t+1),before{a.roster(owner),5,t,{7}},
    plan(before,b.roster(owner),faults==1?Choice{1,2}:Choice{1,2,3}) {
    auto f=polynomial(t,secret);
    for (Index i=1;i<=n;++i) {
      old.push_back({before.id(),i,eval(f,F(i))});
      parent.emplace(i,Group::commit(old.back().value));
      if (i<=n-t) {
        plan.accept(plan.sign(Side::source,i,a.key(i)));
        plan.accept(plan.sign(Side::successor,i,b.key(i)));
      }
    }
  }
};
void simulate(bool timeout,Index t,unsigned seed,bool split=false) {
  Fixture f(t);
  auto r=Round::handoff(f.plan);
  auto n=f.n;
  // Synthetic preprocessing. No participant requires a full coin key.
  auto coin=polynomial(n-t-1,F::random());
  std::vector<std::unique_ptr<Agreement>> nodes;
  std::vector<std::unique_ptr<Storage>> stores;
  for (Index j=1;j<=n;++j) {
    nodes.push_back(std::make_unique<Agreement>(r,f.parent,j,f.b.key(j),
                    CoinKey{publish(coin),eval(coin,F(j))}));
    stores.push_back(std::make_unique<Storage>(r,j,f.parent));
  }
  std::map<Index,Certificate> certs;
  // The first t old dealers are unavailable in the fallback schedule.
  for (Index i=timeout && !split?t+1:1;i<=n;++i) {
    Dealing d(r,f.old[i-1],f.a.key(i));
    Certificate c{d.pub,{}};
    // Malicious dealer signs a consistent but wrong mask constant. The
    // independently constrained point-zero recovery must still work.
    if (split) {
      for (auto& row:c.pub.phi) row.front()=row.front().times(Group::commit(F(1)));
      c.pub.signature=f.a.key(i).sign(c.pub.digest(),dealer_tag());
    }
    auto incorrect=c.pub;
    incorrect.repair.front().front()=incorrect.repair.front().front().times(Group::commit(F(1)));
    incorrect.signature=f.a.key(i).sign(incorrect.digest(),dealer_tag());
    rejects([&]{verify_public(r,f.parent,incorrect);});
    for (Index j=1;j<=n-t;++j) {
      auto slot=d.for_peer(j);
      if (split) {
        slot.instance=c.pub.digest();
        for (auto& x:slot.phi) x=x+F(1);
      }
      auto wrong=slot; wrong.phi[0]=wrong.phi[0]+F(1);
      rejects([&]{stores[j-1]->store(c.pub,wrong,f.b.key(j));});
      c.acks.push_back(stores[j-1]->store(c.pub,slot,f.b.key(j)));
      rejects([&]{stores[j-1]->store(c.pub,slot,f.b.key(j));});
    }
    auto bad=c; bad.acks.back()=bad.acks.front();
    rejects([&]{nodes[0]->certify(bad);});
    bad=c; bad.pub.s.front()=Group::commit(f.secret);
    bad.pub.signature=f.a.key(i).sign(bad.pub.digest(),dealer_tag());
    rejects([&]{nodes[0]->certify(bad);});
    c.verify(r,f.parent);
    certs.emplace(i,c);
  } // No original dealer or polynomial remains available to the recipients.
  for (Index j=0;j<n;++j) {
    if (timeout && !(split && j==0)) nodes[j]->timeout();
    if (j%2) for (auto& [i,c]:certs) nodes[j]->certify(c);
    else for (auto k=certs.rbegin();k!=certs.rend();++k) nodes[j]->certify(k->second);
    if (!timeout && j==0) nodes[j]->timeout();
  }
  // Up to t faulty successors. In the split-timer test one equivocates
  // on the first broadcast, then stops. Other senders are independently delayed.
  auto silent=[&](Index j){return j>0 && j<=t;};
  bool injected=false;
  std::vector<std::deque<Message>> links(n*n);
  std::mt19937 rng(seed);
  bool tamper=false,gap=false;
  for (Index iteration=0;iteration<90000;++iteration) {
    std::vector<Index> ready;
    for (Index j=0;j<n;++j) {
      for (auto& msg:nodes[j]->drain()) if (!silent(j)) {
        for (Index k=0;k<n;++k) if (!silent(k)) links[j*n+k].push_back(msg);
        if (split && !injected && msg.type==Type::value) {
          injected=true;
          for (Index k=0;k<n;++k) if (!silent(k)) {
            auto equiv=msg;
            equiv.sender=2; equiv.sequence=1; equiv.bit=static_cast<Byte>(k%2);
            equiv.sig=f.b.key(2).sign(equiv.wire(),msg_domain());
            require(nodes[k]->receive(equiv));
          }
        }
      }
    }
    for (Index j=0;j<n*n;++j) if (!links[j].empty()) ready.push_back(j);
    if (ready.empty()) break;
    auto id=ready[rng()%ready.size()];
    auto& q=links[id];
    auto& node=*nodes[id%n];
    if (!tamper) {
      auto msg=q.front(); msg.bit^=1;
      rejects([&]{node.receive(msg);});
      tamper=true;
    }
    if (!gap && q.size()>1) { require(!node.receive(q[1])); gap=true; }
    if (node.receive(q.front())) { require(node.receive(q.front())); q.pop_front(); }
  }
  require(tamper && gap && (!split || injected));
  Points result;
  for (Index j=1;j<=n;++j) if (!silent(j-1)) {
    auto& node=*nodes[j-1];
    // A split timer can legitimately decide either path. No timeout alone
    // overrides an available fast slate. All honest decisions must match.
    require(node.selected() && node.selected()==nodes[0]->selected() &&
            node.fallback()==nodes[0]->fallback());
    if (!split) require(node.fallback()==timeout);
    if (!node.fallback()) for (Index d=1;d<=t+1;++d) require(node.selected()->contains(d));
    require(node.selected()->size()==t+1);
    std::map<Index,F> local;
    for (auto i:*node.selected()) {
      if (j<=n-t) { local.emplace(i,stores[j-1]->get(i).s); continue; }
      const auto& c=certs.at(i);
      Recover missing(r,f.parent,c,j);
      auto q=request(r,c.pub,j,f.b.key(j));
      auto forged=q; forged.receiver=1;
      rejects([&]{help(r,c.pub,stores[0]->get(i),forged);});
      Index count=0;
      for (Index h=1;h<=n-t;++h) if (!silent(h-1)) {
        auto fragment=help(r,c.pub,stores[h-1]->get(i),q);
        auto peer=sealed::direct::derive_device_id(r.target.roster.key(h));
        auto bad=fragment; bad.blinded=bad.blinded+F(1);
        rejects([&]{missing.accept(bad,peer);});
        bad=fragment; bad.alternate=bad.alternate+F(1);
        rejects([&]{missing.accept(bad,peer);});
        bad=fragment; bad.prf.response=bad.prf.response+F(1);
        rejects([&]{missing.accept(bad,peer);});
        rejects([&]{missing.accept(fragment,{});});
        missing.accept(fragment,peer);
        rejects([&]{missing.accept(fragment,peer);});
        if (++count<=t) rejects([&]{(void)missing.finish();});
      }
      bool inconsistent=false;
      local.emplace(i,missing.finish(&inconsistent));
      require(inconsistent==split);
    }
    auto share=node.install(local);
    result.push_back({F(j),share.value});
    local.begin()->second=local.begin()->second+F(1);
    rejects([&]{(void)node.install(local);});
  }
  auto basis=interpolate(Points(result.begin(),result.begin()+t+1));
  require(basis.front()==f.secret);
  for (auto& p:result) require(eval(basis,p.x)==p.y);
  std::cout<<"n="<<n<<" fallback="<<nodes[0]->fallback()<<" split="<<split<<" agreement and masked repair passed\n";
}
}
int main() {
  simulate(false,1,23); simulate(true,1,57); simulate(true,2,92); simulate(true,1,31,true);
}
