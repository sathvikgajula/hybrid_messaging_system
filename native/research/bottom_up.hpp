#pragma once
#include "committee.hpp"

namespace sealed::research::bottom_up {
// Isolated algebra from Hajra et al., ePrint 2025/2089, Figures 3 and 4.
// No production key may enter this research harness. Real hardware may forbid
// seed export. HKDF here models a domain-separated device share, not ML-DSA reuse.
inline Point derive(const Roster& roster, Index member, const Key& synthetic_device) {
  require(synthetic_device.export_public()==roster.key(member));
  auto seed=synthetic_device.export_seed();
  auto material=crypto::hkdf_sha384(seed.view(),roster.id(),label("sealed.research.bottom-up.v1"),132);
  material.writable()[0] &= 1;
  material.writable()[66] &= 1;
  Point p{F::decode(material.view().first(66)),F::decode(material.view().last(66))};
  require(p.x!=F());
  return p;
}
inline void distinct(const Points& points) {
  require(points.size()<=65);
  for (Index i=0;i<points.size();++i) {
    require(points[i].x!=F());
    for (Index j=0;j<i;++j) require(points[i].x!=points[j].x);
  }
}
inline F unused(const Points& points) {
  for (int tries=0;tries<32;++tries) {
    auto x=F::random();
    if (x!=F() && std::none_of(points.begin(),points.end(),[&](const auto& p){return p.x==x;}))
      return x;
  }
  throw std::runtime_error("no fresh abscissa");
}
struct Public { Digest roster; Index members, threshold; Points auxiliary; };
inline void check(const Public& pub) {
  require(pub.roster!=Digest{} && pub.members<=32 && pub.threshold>=2 &&
          pub.threshold<=pub.members && pub.auxiliary.size()==pub.members+1-pub.threshold);
  distinct(pub.auxiliary);
}
// m guardian points plus (0,secret) determine degree m. Publish m+1-k helper
// evaluations for a k-of-m policy. This setup is a centralized synthetic fixture.
inline Public share(const Roster& r, Index k, const F& secret, const Points& guardians) {
  require(guardians.size()==r.size() && k>=2 && k<=r.size());
  distinct(guardians);
  auto known=guardians;
  known.push_back({F(),secret});
  auto q=interpolate(known);
  Public pub{r.id(),r.size(),k,{}};
  while (pub.auxiliary.size()<r.size()+1-k) {
    auto x=unused(known);
    Point y{x,eval(q,x)};
    pub.auxiliary.push_back(y);
    known.push_back(y);
  }
  return pub;
}
inline F reconstruct(const Public& pub, const Points& inputs) {
  check(pub);
  require(inputs.size()==pub.threshold);
  auto pts=pub.auxiliary;
  pts.insert(pts.end(),inputs.begin(),inputs.end());
  distinct(pts);
  return interpolate(pts).front();
}

using Oracle = std::function<F(const Points&)>;
struct Sample { F x,z; };
inline F normalized_product(const Points& known,const F& x) {
  F h(1);
  for (auto& point : known) h=h*((point.x-x)/point.x);
  return h;
}
// A box holds f fixed guardian points and interpolates on k-f caller points.
// One paired perturbation recovers a value of the normalized hidden-root polynomial.
inline std::vector<Sample> probe(const Public& pub, const Poly& trace_key,
                                 Index f, Index count, const Oracle& box) {
  check(pub);
  require((trace_key.empty() || trace_key.size()==pub.members) && f && f<pub.threshold && count>f && count<=64);
  Points forbidden=pub.auxiliary;
  for (auto& x : trace_key) forbidden.push_back({x,F()});
  distinct(forbidden);
  std::vector<Sample> samples;
  for (Index round=0;round<count;++round) {
    Points excluded=forbidden, inputs;
    for (Index i=f;i<pub.threshold;++i) {
      Point p{unused(excluded),F::random()};
      inputs.push_back(p);
      excluded.push_back(p);
    }
    const auto pivot=inputs.back();
    forbidden.push_back(pivot);
    auto delta=F::random();
    require(delta!=F());
    auto first=box(inputs);
    inputs.back().y=pivot.y+delta;
    auto diff=box(inputs)-first;
    inputs.pop_back();
    require(diff!=F());
    auto known=normalized_product(pub.auxiliary,pivot.x)*normalized_product(inputs,pivot.x);
    samples.push_back({pivot.x,delta/(diff*known)});
  }
  return samples;
}

// Exact bounded list search over registered roots. Accept only a unique candidate.
// With M evaluations, distinct normalized degree-f candidates agree in at most f.
// No probabilistic claim about an arbitrary adaptive or stateful adversarial box.
inline std::vector<Index> identify(const Public& pub,const Poly& trace_key,Index f,
                                   const std::vector<Sample>& samples,Index errors) {
  check(pub);
  require(trace_key.size()==pub.members && pub.members<=12 && f && f<pub.threshold &&
          samples.size()<=64 && errors<=samples.size() && samples.size()>f+2*errors);
  Points keys=pub.auxiliary;
  for (auto& x:trace_key) keys.push_back({x,F()});
  distinct(keys);
  Points query;
  for (auto& s:samples) {
    for (auto& p:keys) require(s.x!=p.x);
    query.push_back({s.x,s.z});
  }
  distinct(query);
  std::vector<Poly> terms;
  for (const auto& x:trace_key) {
    auto inv=F(1)/x;
    Poly row;
    for (const auto& s:samples) row.push_back((x-s.x)*inv);
    terms.push_back(std::move(row));
  }
  std::vector<Index> result, candidate;
  auto walk=[&](auto&& self,Index start)->void {
    if (candidate.size()==f) {
      Index bad=0;
      for (Index j=0;j<samples.size();++j) {
        F y(1);
        for (auto i:candidate) y=y*terms[i-1][j];
        if (y!=samples[j].z && ++bad>errors) return;
      }
      require(result.empty());
      result=candidate;
      return;
    }
    for (Index i=start;i<=trace_key.size();++i) {
      candidate.push_back(i);
      self(self,i+1);
      candidate.pop_back();
    }
  };
  walk(walk,1);
  require(result.size()==f);
  return result;
}
} // namespace sealed::research::bottom_up
