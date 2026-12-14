#pragma once
#include "nitbuss.hpp"
#include <sodium.h>

// Research-only two-party enrollment. RFC 9497 OPRF mode, suite
// ristretto255-SHA512, with independent transcript-bound proofs. These are
// classical prime-order group operations. No claim of PQ security.
namespace sealed::research::enroll {
using Element=std::array<Byte,32>;
using Hash=std::array<Byte,64>;
inline Hash sha(View data) {
  Hash digest{};
  require(crypto_hash_sha512(digest.data(),data.data(),data.size())==0);
  return digest;
}
inline Element random() {
  Element a{};
  crypto_core_ristretto255_scalar_random(a.data());
  require(a!=Element{});
  return a;
}
inline Element reduce(const Hash& h) {
  Element a{};
  crypto_core_ristretto255_scalar_reduce(a.data(),h.data());
  return a;
}
inline void scalar(const Element& s) {
  Hash h{};
  std::copy(s.begin(),s.end(),h.begin());
  require(reduce(h)==s && s!=Element{});
}
inline void point(const Element& p) {
  require(p!=Element{} && crypto_core_ristretto255_is_valid_point(p.data())==1);
}
inline Element from_uniform(const Hash& h) {
  Element p{};
  require(crypto_core_ristretto255_from_hash(p.data(),h.data())==0);
  point(p);
  return p;
}
inline Element base(const Element& s) {
  Element p{};
  scalar(s);
  require(crypto_scalarmult_ristretto255_base(p.data(),s.data())==0);
  return p;
}
inline Element mul(const Element& s,const Element& p) {
  Element q{};
  point(p); scalar(s);
  require(crypto_scalarmult_ristretto255(q.data(),s.data(),p.data())==0);
  return q;
}
inline Element add(const Element& p,const Element& q) {
  Element out{};
  point(p); point(q);
  require(crypto_core_ristretto255_add(out.data(),p.data(),q.data())==0);
  point(out);
  return out;
}
inline Element response(const Element& w,const Element& e,const Element& x) {
  Element t{},s{};
  crypto_core_ristretto255_scalar_mul(t.data(),e.data(),x.data());
  crypto_core_ristretto255_scalar_add(s.data(),t.data(),w.data());
  return s;
}
// expand_message_xmd with one 64-byte output block (RFC 9380).
inline Element hash_to_group(View input) {
  require(!input.empty() && input.size()<=65535);
  Bytes dst;
  append(dst,label("HashToGroup-OPRFV1-"));
  dst.push_back(0);
  append(dst,label("-ristretto255-SHA512"));
  dst.push_back(static_cast<Byte>(dst.size()));
  Bytes b(128,0);
  append(b,input); codec::append_u16(b,64); b.push_back(0); append(b,dst);
  Bytes x;
  append(x,sha(b)); x.push_back(1); append(x,dst);
  return from_uniform(sha(x));
}
inline Hash finalize(View input,const Element& blind,const Element& evaluated) {
  require(!input.empty() && input.size()<=65535);
  Element inv{};
  scalar(blind);
  require(crypto_core_ristretto255_scalar_invert(inv.data(),blind.data())==0);
  auto n=mul(inv,evaluated);
  Bytes b;
  codec::append_u16(b,static_cast<std::uint16_t>(input.size())); append(b,input);
  codec::append_u16(b,32); append(b,n); append(b,label("Finalize"));
  return sha(b);
}
inline Element hash_scalar(std::string_view tag,const Digest& context,
                           std::initializer_list<Element> points) {
  Bytes b;
  append(b,label(tag)); append(b,context);
  for (auto& p:points) append(b,p);
  return reduce(sha(b));
}
inline Digest binding(const Roster& r,Index i,Index k,const Element& server) {
  point(server);
  require(k>=2 && k<=r.size());
  Bytes b;
  append(b,label("sealed.enroll.v1")); append(b,r.id()); append(b,r.key(i));
  codec::append_u64(b,i); codec::append_u64(b,k); append(b,server);
  return crypto::sha256(b);
}
struct Request { Digest context; Element blinded; };
struct Reply { Element evaluated,a,b,z; };
class Server {
  Element key=random();
 public:
  Server()=default;
  Server(const Server&)=delete;
  ~Server() { sodium_memzero(key.data(),key.size()); }
  Element pin() const { return base(key); }
  Reply evaluate(const Request& req) const {
    auto y=mul(key,req.blinded),w=random(),a=base(w),b=mul(w,req.blinded);
    auto e=hash_scalar("sealed.oprf.dleq.v1",req.context,{pin(),req.blinded,y,a,b});
    return {y,a,b,response(w,e,key)};
  }
};
inline Element H() { return from_uniform(sha(label("sealed.enroll.pedersen.h.v1"))); }
inline Element pedersen(const Element& x,const Element& r) { return add(base(x),mul(r,H())); }
struct Commitment { Index member; Element C,T,zx,zr; Signature signature; };
inline Bytes statement(const Digest& context,const Commitment& c) {
  Bytes b;
  append(b,context);
  for (auto& x:{c.C,c.T,c.zx,c.zr}) append(b,x);
  return b;
}
inline auto tag() { return label("sealed.guardian.commit.v1"); }
inline void verify(const Roster& r,Index k,const Element& pinned,const Commitment& c) {
  auto id=binding(r,c.member,k,pinned);
  require(crypto::VerificationKey::import_raw(r.key(c.member)).verify(statement(id,c),tag(),c.signature));
  auto e=hash_scalar("sealed.enroll.open.v1",id,{c.C,c.T});
  require(pedersen(c.zx,c.zr)==add(c.T,mul(e,c.C)));
}
inline F field(const Element& s) {
  scalar(s);
  std::array<Byte,66> bytes{};
  std::reverse_copy(s.begin(),s.end(),bytes.end()-32);
  return F::decode(bytes);
}
class Guardian {
  const Index me;
  const Element pinned;
  const Digest id;
  Element input{},blind=random(),x{},r{};
  bool spent=false;
 public:
  Guardian(const Roster& roster,Index i,Index k,const Element& pin,const Key& device)
    :me(i),pinned(pin),id(binding(roster,i,k,pin)) {
    require(roster.key(i)==device.export_public());
    auto seed=device.export_seed(); // synthetic device fixture only
    auto secret=crypto::hkdf_sha384(seed.view(),id,label("sealed.enrollment.input.v1"),32);
    std::copy_n(secret.view().begin(),32,input.begin());
  }
  Guardian(const Guardian&)=delete;
  ~Guardian() {
    for (auto p:{&input,&blind,&x,&r}) sodium_memzero(p->data(),p->size());
  }
  Request start() const { return {id,mul(blind,hash_to_group(input))}; }
  Commitment finish(const Reply& reply,const Key& device) {
    require(!std::exchange(spent,true));
    auto req=start();
    auto e=hash_scalar("sealed.oprf.dleq.v1",id,{pinned,req.blinded,reply.evaluated,reply.a,reply.b});
    require(base(reply.z)==add(reply.a,mul(e,pinned)) &&
            mul(reply.z,req.blinded)==add(reply.b,mul(e,reply.evaluated)));
    x=reduce(finalize(input,blind,reply.evaluated));
    sodium_memzero(blind.data(),blind.size());
    r=random();
    auto a=random(),b=random(),C=pedersen(x,r),T=pedersen(a,b);
    auto c=hash_scalar("sealed.enroll.open.v1",id,{C,T});
    Commitment out{me,C,T,response(a,c,x),response(b,c,r),{}};
    out.signature=device.sign(statement(id,out),tag());
    return out;
  }
  // Only the guardian uses this local value, never a response to the owner.
  F local(const Commitment& mine) const {
    require(mine.member==me && mine.C==pedersen(x,r));
    return field(x);
  }
};
} // namespace sealed::research::enroll
