#pragma once
#include "masked_acss.hpp"

// Conditional on reliable authenticated FIFO delivery, a common certified
// coin public polynomial and one live signer state per epoch. Research only.
// Binary validated broadcast and randomized binary consensus follow
// Cachin et al., arXiv:2005.08795, Algorithms 3-4 in a symmetric quorum system.
namespace sealed::research::acss {
enum class Type:Byte { value,aux,coin,decide };
struct Message {
  Digest instance;
  Index slot,step,sender,sequence;
  Type type;
  Byte bit;
  std::optional<Partial> share;
  Signature sig;
  Bytes wire() const {
    Bytes b{static_cast<Byte>(type),bit};
    append(b,instance);
    for (auto i:{slot,step,sender,sequence}) codec::append_u64(b,i);
    if (share) {
      for (auto& y:{share->value,share->a,share->b}) append(b,y.bytes());
      std::array<Byte,66> z{};
      share->response.encode(z); append(b,z);
    }
    return b;
  }
};
inline auto msg_domain() { return label("sealed.research.mvba.v1"); }
struct MvbaConflict { Message a,b; };
inline bool proves_mvba_conflict(const Round& r,const Digest& instance,const MvbaConflict& e) {
  if (e.a.instance!=instance || e.b.instance!=instance || e.a.sender!=e.b.sender) return false;
  auto vk=crypto::VerificationKey::import_raw(r.target.roster.key(e.a.sender));
  if (!vk.verify(e.a.wire(),msg_domain(),e.a.sig) || !vk.verify(e.b.wire(),msg_domain(),e.b.sig))
    return false;
  // Rule 1: Same sender + same sequence with different payload is ALWAYS equivocation.
  if (e.a.sequence==e.b.sequence && e.a.wire()!=e.b.wire()) return true;
  // Rule 2: Per-message-kind conflict rules matching Cachin & Zanolini (arXiv:2005.08795,
  //         §§4 & 6, Algorithms 3-4):
  //   - Type::value and Type::aux: an honest node MAY emit BOTH bit 0 and bit 1
  //     in the same (slot, step), so only duplicate/conflicting emissions for the
  //     SAME (slot, step, type, bit) are equivocations!
  //   - Type::coin: at most ONE coin share per (slot, step).
  //   - Type::decide: at most ONE decision bit per slot (across all steps).
  if (e.a.type!=e.b.type || e.a.slot!=e.b.slot) return false;
  if (e.a.type==Type::decide) return e.a.bit!=e.b.bit;
  if (e.a.step!=e.b.step) return false;
  if (e.a.type==Type::coin) return e.a.wire()!=e.b.wire();
  // Type::value or Type::aux: honest peer emits each (slot, step, type, bit) at most once.
  return e.a.bit==e.b.bit && e.a.sequence!=e.b.sequence;
}
struct CoinKey { Coeff public_key; F secret_share; };
class Agreement {
  struct Step {
    std::set<Index> values[2];
    std::map<Index,unsigned> aux;
    Vector coins;
    unsigned sent=0,delivered=0;
    bool released=false;
  };
  struct Binary {
    Index step=0;
    bool started=false,announced=false;
    std::map<Index,Step> pending;
    std::map<Index,Byte> decisions;
    std::optional<Byte> result;
  };
  const Round r;
  const Vector parent;
  const Index me,t,quorum,need;
  const Key& signing;
  const CoinKey coin;
  Digest instance;
  std::map<Index,Certificate> proven;
  std::vector<Binary> votes;
  std::map<Index,Index> last;
  std::map<std::pair<Index,Index>,Message> seen_by_seq;
  std::map<Index,std::map<Index,Message>> reorder_buf;
  std::vector<MvbaConflict> detected_conflicts;
  Index next=0;
  std::vector<Message> out;
  bool expired=false;
  std::optional<Choice> decision;
  std::function<void(const Message&)> on_emit;

  Bytes context(Index slot,Index step) const {
    Bytes b;
    append(b,label("sealed.mvba.coin.v1")); append(b,instance);
    codec::append_u64(b,slot); codec::append_u64(b,step);
    return b;
  }
  void emit(Index slot,Type type,Byte bit) {
    auto step=votes[slot].step;
    Message m{instance,slot,step,me,++next,type,bit,{},{}};
    if (type==Type::coin && step) m.share=contribute(context(slot,step),coin.secret_share);
    m.sig=signing.sign(m.wire(),msg_domain());
    if (on_emit) on_emit(m);
    out.push_back(std::move(m));
  }
  void propose(Index i,Byte bit) {
    auto& s=votes[i];
    if (s.started) return;
    s.started=true; s.pending[s.step].sent|=1u<<bit;
    emit(i,Type::value,bit);
  }
  void announce(Index i,Byte bit) {
    if (!std::exchange(votes[i].announced,true)) emit(i,Type::decide,bit);
  }
  void advance(Index i) {
    auto& v=votes[i];
    if (v.result || !v.started) return;
    for (Byte b:{0,1}) {
      Index count=0;
      for (auto [_,d]:v.decisions) if (b==d) ++count;
      if (count>t) announce(i,b);
      if (count>=quorum) { v.result=b; return; }
    }
    while (true) {
      auto& s=v.pending[v.step];
      for (Byte b:{0,1}) {
        unsigned mask=1u<<b;
        if (s.values[b].size()>t && !(s.sent&mask)) {
          s.sent|=mask;
          emit(i,Type::value,b);
        }
        if (s.values[b].size()>=quorum && !(s.delivered&mask)) {
          s.delivered|=mask;
          emit(i,Type::aux,b);
        }
      }
      Index eligible=0,counts[4]{};
      for (auto [_,a]:s.aux) if (a && !(a&~s.delivered)) { ++eligible; ++counts[a]; }
      if (eligible<quorum) return;
      if (!s.released) { s.released=true; emit(i,Type::coin,0); }
      if (s.coins.size()<quorum) return;
      // AUX sets remain live while waiting for the common coin.
      unsigned B=0;
      for (unsigned a=1;a<=3;++a) if (counts[a]>=quorum) B=a;
      if (!B) return;
      // Good-case preselected first coin. All following coins are fresh.
      Byte b=1;
      if (v.step) {
        auto input=context(i,v.step);
        append(input,at(s.coins,0).bytes());
        b=crypto::sha256(input)[0]&1u;
      }
      Byte estimate=B==3?b:static_cast<Byte>(B==2);
      if (B!=3 && estimate==b) announce(i,b);
      v.pending.erase(v.step++);
      v.pending[v.step].sent|=1u<<estimate;
      emit(i,Type::value,estimate);
    }
  }
  bool preferred() const {
    for (Index j=1;j<=need;++j) if (!proven.contains(j)) return false;
    return true;
  }
  void drive() {
    if (decision) return;
    if (preferred()) propose(0,1);
    else if (expired) propose(0,0);
    advance(0);
    if (!votes[0].result) return;
    Choice chosen;
    if (*votes[0].result) {
      if (!preferred()) return;
      for (Index i=1;i<=need;++i) chosen.insert(i);
    } else {
      // Asynchronous common subset reduction. A YES needs an independently
      // validated availability certificate. Delay NO until enough YES decisions.
      for (auto& [i,c]:proven) propose(i,1);
      for (Index i=1;i<votes.size();++i) {
        advance(i);
        if (votes[i].result==1 && proven.contains(i)) chosen.insert(i);
      }
      if (chosen.size()<need) return;
      for (Index i=1;i<votes.size();++i) { propose(i,0); advance(i); }
      chosen.clear();
      for (Index i=1;i<votes.size();++i) {
        if (!votes[i].result) return;
        if (*votes[i].result) {
          if (!proven.contains(i)) return;
          if (chosen.size()<need) chosen.insert(i);
        }
      }
    }
    require(chosen.size()==need);
    decision=chosen;
  }
 public:
  Agreement(const Round& round,const Vector& old,Index who,const Key& key,const CoinKey& c)
    :r(round),parent(old),me(who),t(r.target.t),quorum(r.target.roster.size()-t),
     need(r.source.t+1),signing(key),coin(c),votes(r.source.roster.size()+1) {
    require(!r.initial && key.export_public()==r.target.roster.key(me) &&
            coin.public_key.size()==quorum && coin.public_key.front()!=Group{} &&
            coin.public_key.back()!=Group{} && Group::commit(c.secret_share)==evaluate(c.public_key,me));
    Bytes b; append(b,r.id);
    for (auto& g:coin.public_key) append(b,g.bytes());
    for (Index i=1;i<votes.size();++i) append(b,parent.at(i).bytes());
    instance=crypto::sha256(b);
  }
  Agreement(const Agreement&)=delete;
  void certify(const Certificate& cert) {
    cert.verify(r,parent);
    auto [it,added]=proven.emplace(cert.pub.dealer,cert);
    require(added || it->second.pub.digest()==cert.pub.digest());
    drive();
  }
  // A local timer can propose fallback, never select or change a decided set.
  void timeout() { expired=true; drive(); }
  const Digest& instance_id() const { return instance; }
  const std::optional<Choice>& selected() const { return decision; }
  bool fallback() const { return votes[0].result==0; }
  const std::vector<MvbaConflict>& conflicts() const { return detected_conflicts; }
  void set_emit_hook(std::function<void(const Message&)> hook) { on_emit=std::move(hook); }
  // Rehydrate FULL pre-crash consensus state (votes, estimates, sent/delivered
  // masks, coin-release flags, announcements, and sequence watermarks) BEFORE
  // any further signing so restart never re-emits or equivocates!
  void replay_own_emitted(const std::vector<Message>& prior) {
    for (const auto& m:prior) {
      require(m.instance==instance && m.sender==me && m.sequence==next+1 &&
              m.slot<votes.size() && m.bit<2 && m.type<=Type::decide &&
              crypto::VerificationKey::import_raw(r.target.roster.key(me))
                  .verify(m.wire(),msg_domain(),m.sig));
      auto& v=votes[m.slot];
      v.started=true;
      if (m.type==Type::decide) {
        v.announced=true;
        v.decisions.emplace(me,m.bit);
      } else {
        if (m.step>v.step) v.step=m.step;
        auto& s=v.pending[m.step];
        if (m.type==Type::value) {
          s.sent|=1u<<m.bit;
          s.values[m.bit].insert(me);
        } else if (m.type==Type::aux) {
          s.delivered|=1u<<m.bit;
          s.aux[me]|=1u<<m.bit;
        } else if (m.type==Type::coin) {
          s.released=true;
          s.coins.emplace(me,m.share?m.share->value:Group{});
        }
      }
      seen_by_seq.emplace(std::make_pair(me,m.sequence),m);
      last[me]=m.sequence;
      next=m.sequence;
      out.push_back(m);
    }
  }
  std::vector<Message> drain() { return std::exchange(out,{}); }
  // Out-of-order tolerant delivery with bounded per-sender reorder buffer.
  bool receive_buffered(const Message& m) {
    require(m.instance==instance && m.slot<votes.size() && m.bit<2 &&
            m.type<=Type::decide && m.sequence &&
            m.share.has_value()==(m.type==Type::coin && m.step!=0) &&
            crypto::VerificationKey::import_raw(r.target.roster.key(m.sender)).verify(
              m.wire(),msg_domain(),m.sig));
    auto& seq=last[m.sender];
    if (m.sequence<=seq) return receive(m);
    if (m.sequence>seq+1) {
      auto& buf=reorder_buf[m.sender];
      require(m.sequence-seq<=128 && buf.size()<128);
      auto it=buf.find(m.sequence);
      if (it!=buf.end()) {
        if (it->second.wire()!=m.wire()) {
          detected_conflicts.push_back({it->second,m});
          throw std::runtime_error("mvba sequence equivocation");
        }
        return true;
      }
      buf.emplace(m.sequence,m);
      return true;
    }
    if (!receive(m)) return false;
    auto& buf=reorder_buf[m.sender];
    while (!buf.empty() && buf.begin()->first==last[m.sender]+1) {
      auto next_msg=std::move(buf.begin()->second);
      buf.erase(buf.begin());
      if (!receive(next_msg)) {
        buf.emplace(next_msg.sequence,std::move(next_msg));
        break;
      }
    }
    return true;
  }
  // Return false for a gap. The transport must retry in per-sender order.
  bool receive(const Message& m) {
    require(m.instance==instance && m.slot<votes.size() && m.bit<2 &&
            m.type<=Type::decide && m.sequence &&
            m.share.has_value()==(m.type==Type::coin && m.step!=0) &&
            crypto::VerificationKey::import_raw(r.target.roster.key(m.sender)).verify(
              m.wire(),msg_domain(),m.sig));
    auto key=std::make_pair(m.sender,m.sequence);
    if (auto prev=seen_by_seq.find(key); prev!=seen_by_seq.end()) {
      if (prev->second.wire()!=m.wire()) {
        detected_conflicts.push_back({prev->second,m});
        throw std::runtime_error("mvba sequence equivocation");
      }
      return true;
    }
    auto& seq=last[m.sender];
    if (m.sequence<=seq) return true;
    if (m.sequence!=seq+1) return false;
    auto& v=votes[m.slot];
    if (m.type==Type::decide) v.decisions.emplace(m.sender,m.bit);
    else if (!v.result && m.step>=v.step) {
      if (m.step-v.step>8) return false;
      if (m.share) verify_partial(context(m.slot,m.step),evaluate(coin.public_key,m.sender),*m.share);
      auto& s=v.pending[m.step];
      if (m.type==Type::value) s.values[m.bit].insert(m.sender);
      if (m.type==Type::aux) s.aux[m.sender]|=1u<<m.bit;
      if (m.type==Type::coin) s.coins.emplace(m.sender,m.share?m.share->value:Group{});
    }
    seen_by_seq.emplace(key,m);
    seq=m.sequence;
    drive();
    return true;
  }
  // Use the local delivery or a verified masked recovery. Each dealer
  // contribution is checked against the exact decided transcript.
  Share install(const std::map<Index,F>& local) const {
    require(decision && local.size()==need);
    Points s;
    for (auto d:*decision) {
      auto y=local.at(d);
      require(Group::commit(y)==evaluate(proven.at(d).pub.s,me));
      s.push_back({F(d),y});
    }
    return {r.target.id(),me,interpolate(s)[0]};
  }
};
} // namespace sealed::research::acss
