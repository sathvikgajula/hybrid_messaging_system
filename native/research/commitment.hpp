#pragma once
#include "committee.hpp"

// Public exponent interpolation for the GetNewCom algebra only. A small
// classical test group, never a PQ commitment or a production parameter set.
// p = 2^521 - 1, q = 336p + 1 prime, g = 2^336 mod q has order p.
namespace sealed::research::fast {
class Group {
  using Num=std::unique_ptr<BIGNUM,decltype(&BN_clear_free)>;
  static Num number() {
    Num x(BN_new(),BN_clear_free); require(bool(x)); return x;
  }
  static BN_CTX* ctx() {
    thread_local std::unique_ptr<BN_CTX,decltype(&BN_CTX_free)> c(BN_CTX_new(),BN_CTX_free);
    require(bool(c)); return c.get();
  }
  static const BIGNUM* modulus() {
    static auto q=[]{
      auto v=number();
      require(BN_set_bit(v.get(),521) && BN_sub_word(v.get(),1) && BN_mul_word(v.get(),336) &&
              BN_add_word(v.get(),1) && BN_check_prime(v.get(),ctx(),nullptr)==1);
      return v;
    }();
    return q.get();
  }
  std::array<Byte,67> data{};
  Num integer() const { auto x=number(); require(BN_bin2bn(data.data(),67,x.get())); return x; }
  explicit Group(const BIGNUM* v) { require(BN_bn2binpad(v,data.data(),67)==67); }
 public:
  Group() { data.back()=1; }
  bool operator==(const Group&) const=default;
  View bytes() const { return data; }
  static Group decode(View raw) {
    require(raw.size()==67);
    auto v=number();
    require(BN_bin2bn(raw.data(),67,v.get()) && !BN_is_zero(v.get()) &&
            BN_cmp(v.get(),modulus())<0);
    // Verify membership in the prime-order p = 2^521 - 1 subgroup: v^p == 1 mod q.
    auto p=number(), check=number();
    require(BN_set_bit(p.get(),521) && BN_sub_word(p.get(),1) &&
            BN_mod_exp(check.get(),v.get(),p.get(),modulus(),ctx()) && BN_is_one(check.get()));
    return Group(v.get());
  }
  Group times(const Group& other) const {
    auto v=number();
    require(BN_mod_mul(v.get(),integer().get(),other.integer().get(),modulus(),ctx()));
    return Group(v.get());
  }
  Group power(const F& x) const {
    std::array<Byte,66> b{};
    x.encode(b);
    auto e=number(),v=number();
    require(BN_bin2bn(b.data(),66,e.get()) &&
            BN_mod_exp(v.get(),integer().get(),e.get(),modulus(),ctx()));
    return Group(v.get());
  }
  // Research hash-to-subgroup for threshold exponentiation. Map a hash,
  // not a known power of g (which would make g^key sufficient to predict it).
  static Group base(View context) {
    auto h=crypto::sha384(context);
    auto x=number(),e=number(),v=number();
    require(BN_bin2bn(h.data(),static_cast<int>(h.size()),x.get()) &&
            BN_set_word(e.get(),336) && BN_mod_exp(v.get(),x.get(),e.get(),modulus(),ctx()) &&
            !BN_is_one(v.get()) && !BN_is_zero(v.get()));
    return Group(v.get());
  }
  static Group commit(const F& x) {
    auto g=number();
    require(BN_set_bit(g.get(),336));
    return Group(g.get()).power(x);
  }
};
using Vector=std::map<Index,Group>;
inline Group at(const Vector& points,Index pos) {
  require(!points.empty() && points.size()<=32 && pos<=32);
  Group result;
  for (auto& [i,y]:points) {
    require(i && i<=32);
    F w(1);
    for (auto& [j,unused]:points) if (j!=i) w=w*((F(pos)-F(j))/(F(i)-F(j)));
    result=result.times(y.power(w));
  }
  return result;
}
} // namespace sealed::research::fast
