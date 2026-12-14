#pragma once
#include "off_grid.hpp"

namespace sealed::research::grid {
inline Digest authorization(const Transition& t) {
  require(t.previous!=Digest{} && t.next!=Digest{} && t.previous!=t.next &&
          t.statement!=Digest{} && t.nonce!=Digest{});
  Bytes b;
  append(b,label("sealed.research.epoch-authorization.v1"));
  for (auto& d:{t.previous,t.next,t.statement,t.nonce}) append(b,d);
  return crypto::sha256(b);
}

// Shmueli-Zhandry, section on non-collapsing hashes. One-bit relation.
// The backend fixes the authenticated CRS, input length and hash circuit.
// The signature is the whole preimage, with the message bit in its MSB.
struct PublicCircuit {
  virtual ~PublicCircuit()=default;
  virtual Index preimage_bytes() const=0;
  virtual Digest evaluate(View preimage) const=0;
};
inline bool verify_bit(const PublicCircuit& crs,const Digest& pk,Byte m,View sigma) {
  return m<=1 && pk!=Digest{} && !sigma.empty() && sigma.size()<=crypto::record_limit &&
         sigma.size()==crs.preimage_bytes() && (sigma[0]>>7)==m &&
         crypto::ct_equal(crs.evaluate(sigma),pk);
}
class QuantumState {
  bool used=false;
  virtual Bytes measure(const Digest& message)=0;
 protected:
  QuantumState()=default;
 public:
  virtual ~QuantumState()=default;
  QuantumState(const QuantumState&)=delete;
  QuantumState& operator=(const QuantumState&)=delete;
  Bytes sign_once(const Transition& t) {
    require(!std::exchange(used,true));
    auto result=measure(authorization(t));
    require(!result.empty() && result.size()<=crypto::record_limit);
    return result;
  }
};

// PQQS '26 eq. 3.66, private circuit internals, bits encoded individually.
// Revealing these matrices would allow forgery. Never export them as a key.
struct AffineRelation {
  Digest y;
  std::vector<Bytes> A,B; // columns
  Bytes bn,bl;
  bool verify(const Digest& pk,View m,View sigma) const {
    auto bits=[](View v) { return std::all_of(v.begin(),v.end(),[](Byte x){return x<=1;}); };
    auto n=bn.size();
    if (y==Digest{} || pk!=y || !n || n>512 || A.empty() || A.size()>=n ||
        B.empty() || B.size()>n-A.size() || m.size()!=B.size() || bl.size()!=m.size() ||
        sigma.size()!=n || !bits(bn) || !bits(bl) || !bits(m) || !bits(sigma)) return false;
    std::vector<Bytes> pivots(n);
    auto insert=[&](Bytes v,bool independent) {
      if (v.size()!=n || !bits(v)) return false;
      for (Index j=0;j<n;++j) if (v[j]) {
        if (pivots[j].empty()) {
          if (independent) pivots[j]=std::move(v);
          return independent;
        }
        for (Index k=j;k<n;++k) v[k]^=pivots[j][k];
      }
      return !independent;
    };
    for (auto& a:A) if (!insert(a,true)) return false;
    Bytes v=bn;
    for (Index i=0;i<n;++i) v[i]^=sigma[i];
    for (Index j=0;j<B.size();++j) {
      if (B[j].size()!=n || !bits(B[j])) return false;
      if (m[j]!=bl[j]) for (Index i=0;i<n;++i) v[i]^=B[j][i];
    }
    if (!insert(v,false)) return false;
    for (auto& b:B) if (!insert(b,true)) return false;
    return true;
  }
};

// Separate, explicit classical profile. The provider MUST perform this entire
// operation inside the attested security boundary, including rollback protection.
struct RatchetResult {
  Digest binding;
  std::uint64_t counter;
  Handle key;
};
struct RatchetHardware {
  virtual ~RatchetHardware()=default;
  virtual bool attest_tip(const Transition&,std::uint64_t counter,View quote)=0;
  // Compare epoch id AND counter, derive a nonexportable successor, retire old
  // handle and commit the new tip atomically. No output on crash or stale tip.
  virtual RatchetResult advance(const Transition&,std::uint64_t counter,View certificate)=0;
};
class HardwareRatchet {
  const std::uint64_t expected;
  const Transition request;
  bool used=false;
 public:
  HardwareRatchet(const Plan& p,View sealed_object)
    :expected(p.before.number),request{p.before.id(),p.after.id(),crypto::sha256(sealed_object),challenge()} {
    require(p.approved() && !sealed_object.empty() && sealed_object.size()<=crypto::record_limit);
  }
  HardwareRatchet(const HardwareRatchet&)=delete;
  const Transition& binding() const { return request; }
  Handle advance(RatchetHardware& hw,View quote,View cert) {
    require(!std::exchange(used,true) && !quote.empty() && !cert.empty() &&
            quote.size()<=crypto::record_limit && cert.size()<=crypto::record_limit &&
            hw.attest_tip(request,expected,quote));
    auto result=hw.advance(request,expected,cert);
    require(result.counter==expected+1 && result.binding==authorization(request) && result.key!=Handle{});
    return result.key;
  }
};
} // namespace sealed::research::grid
