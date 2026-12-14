#pragma once
#include "optimistic.hpp"

namespace sealed::research::fast {
// Hu et al. Algorithm 4. The parent commitment vector and selected roots
// must be independently pinned by agreement. No private scalar in NEWCOM/AUX.
struct NewCom { Digest round; Index sender; Group value; Signature signature; };
inline Bytes report(const Round& r,Index i,const Group& y) {
  Bytes b; append(b,r.id); codec::append_u64(b,i); append(b,y.bytes()); return b;
}
inline auto report_context() { return label("sealed.research.newcom.v1"); }
inline NewCom announce(const Round& r,const Share& s,const Key& key) {
  require(s.epoch==r.target.id() && r.target.roster.key(s.owner)==key.export_public());
  auto y=Group::commit(s.value);
  return {r.id,s.owner,y,key.sign(report(r,s.owner,y),report_context())};
}
inline Vector expand(const Round& r,const Vector& basis) {
  require(basis.size()==r.target.t+1);
  Vector result;
  for (Index i=1;i<=r.target.roster.size();++i) result.emplace(i,at(basis,i));
  return result;
}
class NewCommitments {
  const Round round;
  const Group secret;
  const Vector parent;
  const std::map<Index,Digest> selected;
  Vector reports;
  std::map<Index,Vector> aux;
  bool repair=false;
 public:
  NewCommitments(const Round& r,const Group& initial,const Vector& predecessor,
                 const std::map<Index,Digest>& roots)
    :round(r),secret(initial),parent(predecessor),selected(roots) {
    require(!r.initial && roots.size()==r.source.t+1);
    Vector basis;
    for (auto& [i,root]:selected) {
      (void)r.source.roster.key(i);
      require(root!=Digest{});
      basis.emplace(i,parent.at(i));
    }
    require(at(basis,0)==secret);
  }
  bool pessimistic() const { return repair; }
  void error() { repair=true; }
  void accept(const NewCom& p) {
    require(!repair && p.round==round.id &&
      crypto::VerificationKey::import_raw(round.target.roster.key(p.sender)).verify(
        report(round,p.sender,p.value),report_context(),p.signature));
    auto [it,ok]=reports.emplace(p.sender,p.value);
    if (!ok && it->second!=p.value) error();
  }
  void accept(const Auxiliary& p) {
    require(repair && selected.at(p.from)==verify(round,p));
    auto& row=aux[p.from];
    auto [it,ok]=row.emplace(p.to,p.value);
    require(ok || it->second==p.value);
  }
  std::optional<Vector> finish() {
    const auto need=round.target.t+1;
    if (!repair) {
      if (reports.size()<need) return {};
      Vector basis;
      for (auto& point:reports) if (basis.size()<need) basis.insert(point);
      if (at(basis,0)!=secret) { error(); return {}; }
      auto v=expand(round,basis);
      for (auto& [j,y]:reports) if (v.at(j)!=y) { error(); return {}; }
      return v;
    }
    // One signed opening per selected dealer per assisting recipient. Check
    // each dealer's old constant and all extra evaluations before combining.
    std::map<Index,Vector> polys;
    for (auto& [i,root]:selected) {
      if (aux[i].size()<need) return {};
      auto& basis=polys[i];
      for (auto& item:aux[i]) if (basis.size()<need) basis.insert(item);
      require(at(basis,0)==parent.at(i));
      for (auto& [j,y]:aux[i]) require(at(basis,j)==y);
    }
    Vector v;
    for (Index j=1;j<=round.target.roster.size();++j) {
      Vector column;
      for (auto& [i,basis]:polys) column.emplace(i,at(basis,j));
      v.emplace(j,at(column,0));
    }
    return v;
  }
};
// Release only the locally consistent result. The caller still needs a common
// vector certificate, verified parent, durable vote lock and ACSS availability.
inline void check_local(const Round& r,const Vector& agreed,const Share& local) {
  require(local.epoch==r.target.id() && agreed.size()==r.target.roster.size() &&
          agreed.at(local.owner)==Group::commit(local.value));
}
} // namespace sealed::research::fast
