#pragma once
#include "committee.hpp"
#include <bit>
#include <openssl/rand.h>

// Small-set research realization of Farras and Guiot, ePrint 2025/1120,
// Section 5.2. Projected shares and a known coalition size. Exponential space.
// No production keys or claims of full-share security.
namespace sealed::research::projection {
using Word=std::uint64_t;
using Mask=unsigned;
struct Value {
  Word a,b;
  bool operator==(const Value&) const=default;
  Value operator+(Value x) const { return {a+x.a,b+x.b}; }
  Value operator-(Value x) const { return {a-x.a,b-x.b}; }
};
struct Pair { Value zero,value; };
inline constexpr Index bits=128;
using Block=std::array<Pair,bits>;
using Slice=std::vector<Block>;
using Projection=std::vector<Slice>;
using Oracle=std::function<Value(const Projection&)>;
inline void randomize(Block& b) {
  require(RAND_priv_bytes(reinterpret_cast<unsigned char*>(b.data()),static_cast<int>(sizeof(b)))==1);
}
inline Word random_word() {
  Word x;
  require(RAND_priv_bytes(reinterpret_cast<unsigned char*>(&x),sizeof(x))==1);
  return x;
}
inline Index pick(Index n) {
  require(n && n<=256);
  Word x;
  do { x=random_word(); } while (x<(Word(0)-n)%n);
  return static_cast<Index>(x%n);
}
inline Index size(Mask m) { return static_cast<Index>(std::popcount(m)); }
inline bool bit(Value id,Index q) { return ((q<64?id.a:id.b)>>(q%64))&1; }
struct Evidence { Index member; std::vector<Word> proof; };
struct Verification {
  std::vector<Word> second;
  bool verify(const Evidence& e) const {
    return e.member<second.size() && !e.proof.empty() && e.proof.size()<=second.size() &&
      std::find(e.proof.begin(),e.proof.end(),second[e.member])!=e.proof.end();
  }
};
struct Tracer {
  struct Slot { Index coalition; std::vector<Block> dummy; };
  std::vector<Word> first;
  std::vector<std::vector<Slot>> slots;
  Projection generate(Index c,Index extra,Index q) const {
    require(c && extra && c<first.size() && extra<=first.size()-c && q<bits);
    auto& level=slots.at(c+extra);
    Projection out(extra,Slice(level.size()));
    for (Index j=0;j<extra;++j) for (Index i=0;i<level.size();++i) {
      randomize(out[j][i]);
      if (level[i].coalition==c) out[j][i][q]=level[i].dummy.at(j)[q];
    }
    return out;
  }
  Evidence trace(Index c,Index repetitions,const Oracle& box) const {
    require(c && c<first.size() && repetitions && repetitions<=9 && repetitions%2);
    std::optional<Index> found;
    std::vector<Word> proof;
    for (Index extra=1;extra<=first.size()-c;++extra) {
      const auto& level=slots.at(c+extra);
      if (std::none_of(level.begin(),level.end(),[&](auto& x){return x.coalition==c;})) continue;
      Value id{};
      for (Index q=0;q<bits;++q) {
        Index ones=0;
        for (Index h=0;h<repetitions;++h) ones+=box(generate(c,extra,q)).a&1u;
        if (ones>repetitions/2) (q<64?id.a:id.b)|=Word(1)<<(q%64);
      }
      for (Index i=0;i<first.size();++i) if (first[i]==id.a) {
        require(!found || *found==i);
        found=i;
        proof.push_back(id.b);
      }
    }
    require(found.has_value());
    return {*found,std::move(proof)};
  }
};
struct Distribution {
  Tracer tk;
  Verification vk;
  std::vector<std::vector<Slice>> shares;
  Projection project(Mask group,Index level) const {
    require(group && group<(1u<<shares.size()) && size(group)<=level && level<=shares.size());
    Projection result;
    for (Index i=0;i<shares.size();++i) if ((group>>i)&1) result.push_back(shares[i][level]);
    return result;
  }
};
inline std::optional<Value> reconstruct(const Projection& p) {
  require(!p.empty() && p.size()<=6 && p[0].size()<=63);
  for (auto& member:p) require(member.size()==p[0].size());
  std::optional<Value> result;
  for (Index i=0;i<p[0].size();++i) for (Index q=0;q<bits;++q) {
    Pair sum{};
    for (auto& member:p) {
      sum.zero=sum.zero+member[i][q].zero;
      sum.value=sum.value+member[i][q].value;
    }
    if (sum.zero==Value{}) {
      require(!result);
      result=sum.value;
    }
  }
  return result;
}
// Minimal authorized sets specify monotone DNF. Within each projected level,
// shuffle the columns together, hide the secret arm and pad all other arms.
// Zero-sum markers for dummy arms exist only with the corresponding pseudoshare.
inline Distribution share(Index n,const std::set<Mask>& minimal,Value secret) {
  require(n>=2 && n<=6 && !minimal.empty() && minimal.size()<=63);
  const Mask end=1u<<n;
  for (auto a:minimal) {
    require(a && a<end);
    for (auto b:minimal) require(a==b || (a&b)!=a);
  }
  Distribution d;
  d.tk.slots.resize(n+1);
  d.shares.resize(n,std::vector<Slice>(n+1));
  std::vector<Value> ids;
  std::set<Word> left,right;
  for (Index i=0;i<n;++i) {
    Value id{random_word(),random_word()};
    require(left.insert(id.a).second && right.insert(id.b).second);
    ids.push_back(id); d.tk.first.push_back(id.a); d.vk.second.push_back(id.b);
  }
  std::vector<Mask> columns;
  for (Mask m=1;m<end;++m) columns.push_back(m);
  for (Index j=columns.size();j>1;--j) std::swap(columns[j-1],columns[pick(j)]);
  for (auto group:columns) {
    Index extra=n;
    for (auto a:minimal) extra=std::min(extra,size(a&~group));
    Index level=size(group)+extra;
    auto& slot=d.tk.slots[level].emplace_back();
    std::vector<Block*> active;
    for (Index i=0;i<n;++i) {
      auto& b=d.shares[i][level].emplace_back();
      randomize(b);
      if ((group>>i)&1) active.push_back(&b);
    }
    auto marker=[&](Index q,Value val) {
      Pair last{{},val};
      for (Index i=0;i+1<active.size();++i) {
        auto& v=(*active[i])[q];
        last.zero=last.zero-v.zero; last.value=last.value-v.value;
      }
      (*active.back())[q]=last;
    };
    if (!extra) { marker(pick(bits),secret); continue; }
    slot.coalition=size(group);
    auto pos=pick(active.size());
    Index who=0;
    for (;who<n;++who) if ((group>>who)&1) {
      if (!pos) break;
      --pos;
    }
    slot.dummy.resize(extra);
    for (auto& b:slot.dummy) { randomize(b); active.push_back(&b); }
    for (Index q=0;q<bits;++q) marker(q,{Word(bit(ids.at(who),q)),0});
  }
  return d;
}
} // namespace sealed::research::projection
