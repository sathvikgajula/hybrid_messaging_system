#pragma once
#include "bottom_up.hpp"

// Synthetic inputs only. Hajra et al. 2025/2089, NITBUSS. Variable time.
// The verifier must obtain the enrollment independently of the accuser.
namespace sealed::research::nit {
using namespace bottom_up;
using Image = std::array<Byte,48>;
struct Receipt { Image u; Signature signature; };
struct Opening { Index member; F root; };
using Proof = std::vector<Opening>;

inline Image image(const Digest& roster, const F& x) {
  Bytes b;
  append(b,label("sealed.research.nitbuss.image.v1"));
  append(b,roster);
  std::array<Byte,66> enc{};
  x.encode(enc);
  append(b,enc);
  return crypto::sha384(b);
}
inline Digest statement(const Public& p) {
  check(p);
  Bytes b;
  append(b,p.roster);
  codec::append_u64(b,p.members);
  codec::append_u64(b,p.threshold);
  for (auto& pt:p.auxiliary) {
    std::array<Byte,66> enc{};
    pt.x.encode(enc); append(b,enc);
    pt.y.encode(enc); append(b,enc);
  }
  return crypto::sha256(b);
}
inline Bytes binding(const Digest& id, Index i, const Image& u) {
  Bytes b;
  append(b,id); codec::append_u64(b,i); append(b,u);
  return b;
}
inline auto context() { return label("sealed.research.nitbuss.enrollment.v1"); }
inline Receipt enroll(const Public& p,const Roster& r,Index i,const Key& device) {
  require(r.id()==p.roster && r.size()==p.members);
  auto u=image(r.id(),derive(r,i,device).x);
  return {u,device.sign(binding(statement(p),i,u),context())};
}

// Polynomial arithmetic. Empty vector represents zero. Inputs to reduce are monic.
inline void trim(Poly& a) { while (!a.empty() && a.back()==F()) a.pop_back(); }
inline Poly monic(Poly a) {
  trim(a);
  require(!a.empty());
  auto inv=F(1)/a.back();
  for (auto& c:a) c=c*inv;
  return a;
}
inline Poly reduce(Poly a,const Poly& b,Poly* quotient=nullptr) {
  require(!b.empty() && b.back()==F(1));
  if (quotient) quotient->assign(a.size()<b.size()?0:a.size()-b.size()+1,F());
  while (a.size()>=b.size()) {
    auto k=a.size()-b.size();
    auto v=a.back();
    if (quotient) (*quotient)[k]=v;
    for (Index i=0;i<b.size();++i) a[k+i]=a[k+i]-v*b[i];
    trim(a);
  }
  return a;
}
inline Poly mul(const Poly& a,const Poly& b,const Poly& mod) {
  if (a.empty() || b.empty()) return {};
  Poly c(a.size()+b.size()-1);
  for (Index i=0;i<a.size();++i)
    for (Index j=0;j<b.size();++j) c[i+j]=c[i+j]+a[i]*b[j];
  return reduce(std::move(c),mod);
}
// Cantor-Zassenhaus for distinct linear factors. Fail closed on an unsplit
// or repeated factor. No list of guardian abscissas is used to factor g.
inline void split(const Poly& p,Poly& roots) {
  require(p.size()>=2 && p.size()<=11 && p.back()==F(1));
  if (p.size()==2) { roots.push_back(F()-p[0]); return; }
  for (int tries=0;tries<32;++tries) {
    Poly base{F::random(),F(1)}, a{F(1)};
    // (p_field - 1)/2 = 2^520 - 1.
    for (int i=0;i<520;++i) a=mul(mul(a,a,p),base,p);
    if (a.empty()) continue;
    a[0]=a[0]-F(1);
    trim(a);
    Poly d=p;
    while (!a.empty()) {
      auto m=monic(std::move(a));
      a=reduce(std::move(d),m);
      d=std::move(m);
    }
    if (d.size()==1 || d.size()==p.size()) continue;
    Poly other;
    require(reduce(p,d,&other).empty());
    split(d,roots);
    split(other,roots);
    return;
  }
  throw std::runtime_error("no distinct linear factorization");
}

// Berlekamp-Welch unique decoding. Q(x_i)=z_i E(x_i), monic E of degree e.
// Try smaller error counts first to avoid free variables in the locator.
inline Poly decode(const std::vector<Sample>& s,Index f,Index errors) {
  require(f && f<=10 && s.size()<=64 && errors<=8 && s.size()>f+2*errors);
  Points coords;
  for (auto& pt:s) coords.push_back({pt.x,pt.z});
  distinct(coords);
  for (Index e=0;e<=errors;++e) {
    Index q=f+e+1, cols=q+e;
    std::vector<Poly> a(s.size(),Poly(cols+1));
    for (Index i=0;i<s.size();++i) {
      F power(1);
      for (Index j=0;j<q;++j) {
        a[i][j]=power;
        if (j<=e) a[i][q+j]=(j==e?s[i].z:F()-s[i].z)*power;
        power=power*s[i].x;
      }
    }
    bool full=true;
    for (Index j=0;j<cols;++j) {
      Index k=j;
      while (k<a.size() && a[k][j]==F()) ++k;
      if (k==a.size()) { full=false; break; }
      std::swap(a[j],a[k]);
      auto inv=F(1)/a[j][j];
      for (Index c=j;c<=cols;++c) a[j][c]=a[j][c]*inv;
      for (Index i=0;i<a.size();++i) if (i!=j) {
        auto v=a[i][j];
        for (Index c=j;c<=cols;++c) a[i][c]=a[i][c]-v*a[j][c];
      }
    }
    if (!full) continue;
    Poly numerator,locator,g;
    for (Index j=0;j<cols;++j) (j<q?numerator:locator).push_back(a[j].back());
    locator.emplace_back(1);
    if (!reduce(numerator,locator,&g).empty()) continue;
    trim(g);
    if (g.size()!=f+1 || g[0]!=F(1)) continue;
    Index bad=0;
    for (auto& pt:s) if (eval(g,pt.x)!=pt.z) ++bad;
    if (bad<=e) return g;
  }
  throw std::runtime_error("no unique normalized trace");
}

class Registry {
  Public pub;
  std::map<Image,Index> images;
 public:
  Registry(const Public& p,const Roster& r,const std::vector<Receipt>& receipts):pub(p) {
    require(r.id()==p.roster && r.size()==p.members && receipts.size()==p.members);
    auto id=statement(pub);
    for (Index i=1;i<=r.size();++i) {
      auto& v=receipts[i-1];
      require(v.u!=image(r.id(),F()) && images.emplace(v.u,i).second &&
        crypto::VerificationKey::import_raw(r.key(i)).verify(binding(id,i,v.u),context(),v.signature));
      for (auto& a:p.auxiliary) require(v.u!=image(r.id(),a.x));
    }
  }
  void verify(const Proof& proof) const {
    require(!proof.empty() && proof.size()<pub.threshold);
    Index last=0;
    for (auto& w:proof) {
      auto it=images.find(image(pub.roster,w.root));
      require(w.member>last && it!=images.end() && it->second==w.member);
      last=w.member;
    }
  }
  Proof trace(Index f,Index errors,const Oracle& box) const {
    require(f && f<pub.threshold && f<=10 && errors<=8);
    auto samples=probe(pub,{},f,f+2*errors+2,box);
    Poly roots;
    split(monic(decode(samples,f,errors)),roots);
    Proof result;
    for (auto& x:roots) {
      auto it=images.find(image(pub.roster,x));
      require(it!=images.end());
      result.push_back({it->second,x});
    }
    std::sort(result.begin(),result.end(),[](auto& a,auto& b){return a.member<b.member;});
    require(result.size()==f);
    verify(result);
    return result;
  }
};

// NISKR-style test adapter. Only a synthetic signing seed is permitted here.
inline Public backup(const Roster& r,Index k,const Key& owner,const Points& pts) {
  require(crypto::sha256(owner.export_public())==r.owner());
  auto seed=owner.export_seed();
  require(seed.view().size()==32);
  std::array<Byte,66> field{};
  std::copy(seed.view().begin(),seed.view().end(),field.end()-32);
  return share(r,k,F::decode(field),pts);
}
inline Key restore(const Public& p,const Points& pts,const Roster& r) {
  require(p.roster==r.id() && p.members==r.size());
  std::array<Byte,66> field{};
  reconstruct(p,pts).encode(field);
  require(std::all_of(field.begin(),field.end()-32,[](Byte v){return v==0;}));
  auto result=Key::import_seed(View(field).last(32));
  require(crypto::sha256(result.export_public())==r.owner());
  return result;
}
} // namespace sealed::research::nit
