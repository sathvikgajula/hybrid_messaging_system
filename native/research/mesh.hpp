#pragma once
#include "off_grid.hpp"
#include "optimistic.hpp"
#include <deque>
#include <thread>

// Narrow subset of the public Meshtastic Client API. No routing by name, no
// reconfiguration, no default/broadcast peer, no logging of config or payloads.
namespace sealed::research::mesh915 {
using namespace grid;
using Clock=std::chrono::steady_clock;
using Deadline=Clock::time_point;
using namespace std::chrono_literals;
constexpr Index mtu=192;
// Software dispatch ceilings for the fixed US915 bench profile. A full
// 192-byte send is spaced by at least five seconds. Budget one queue
// timeout in each direction. No claim of measured RF capacity or authority.
inline constexpr qos::Budget radio_limits{
    qos::Medium::lora, mtu, mtu*8/5, 60000, 10000, qos::Power::battery};
struct Radio {
  virtual ~Radio()=default;
  virtual void write_packet(View)=0;
  virtual std::optional<Bytes> read_packet(Deadline)=0;
};

namespace pb {
inline void put(Bytes& b,std::uint32_t n) {
  while (n>=128) { b.push_back(static_cast<Byte>((n&127)|128)); n>>=7; }
  b.push_back(static_cast<Byte>(n));
}
inline void number(Bytes& b,unsigned key,std::uint32_t val) {
  put(b,key<<3); put(b,val);
}
inline void fixed(Bytes& b,unsigned key,std::uint32_t val) {
  put(b,(key<<3)|5);
  for (unsigned j=0;j<32;j+=8) b.push_back(static_cast<Byte>(val>>j));
}
inline void bytes(Bytes& b,unsigned key,View v) {
  require(v.size()<=512);
  put(b,(key<<3)|2); put(b,static_cast<std::uint32_t>(v.size())); append(b,v);
}
inline std::uint64_t get(View& in) {
  std::uint64_t v=0;
  for (unsigned i=0;i<=63;i+=7) {
    require(!in.empty());
    auto c=in[0]; in=in.subspan(1);
    require(i!=63 || c<=1);
    v|=std::uint64_t(c&127)<<i;
    if (!(c&128)) return v;
  }
  throw std::runtime_error("invalid protobuf");
}
struct Field { unsigned key,wire; std::uint64_t value; View data; };
class Message {
  std::vector<Field> fields;
  const Field* lookup(unsigned key,unsigned wire) const {
    const Field* result=nullptr;
    for (auto& f:fields) if (f.key==key) {
      require(f.wire==wire && !result);
      result=&f;
    }
    return result;
  }
 public:
  explicit Message(View input) {
    require(input.size()<=512);
    while (!input.empty()) {
      auto tag=get(input);
      require(tag>=8 && tag<=0xffffffff);
      Field f{unsigned(tag>>3),unsigned(tag&7),0,{}};
      if (f.wire==0) f.value=get(input);
      else {
        require(f.wire==1 || f.wire==2 || f.wire==5);
        auto size=f.wire==2?get(input):(f.wire==1?8u:4u);
        require(size<=input.size());
        f.data=input.first(static_cast<Index>(size)); input=input.subspan(f.data.size());
        if (f.wire==5) for (unsigned k=0;k<4;++k) f.value|=std::uint64_t(f.data[k])<<(8*k);
      }
      fields.push_back(f);
    }
  }
  bool has(unsigned key) const {
    return std::any_of(fields.begin(),fields.end(),[&](auto& f){return f.key==key;});
  }
  std::uint32_t num(unsigned key,unsigned wire=0) const {
    auto f=lookup(key,wire);
    if (!f) return 0;
    require(f->value<=0xffffffff);
    return static_cast<std::uint32_t>(f->value);
  }
  View data(unsigned key) const {
    auto f=lookup(key,2);
    require(f);
    return f->data;
  }
  void oneof(unsigned first) const {
    require(std::count_if(fields.begin(),fields.end(),[&](auto& f){return f.key>=first;})==1);
  }
};
} // namespace pb

inline std::uint32_t random_id() {
  auto r=challenge();
  Index off=0;
  return codec::read_u32(r,off)|1u;
}
struct Address {
  std::uint32_t local,peer,channel;
  void check() const {
    require(local>=4 && peer>=4 && local<0xfffffffeu && peer<0xfffffffeu && local!=peer && channel<=7);
  }
};
inline Bytes packet(Address a,View part,std::uint32_t id) {
  a.check();
  require(part.size()>header && part.size()<=mtu && id);
  Bytes d,p,t;
  pb::number(d,1,256); pb::bytes(d,2,part);
  pb::fixed(p,2,a.peer); pb::number(p,3,a.channel); pb::bytes(p,4,d);
  pb::fixed(p,6,id); pb::number(p,9,1); pb::number(p,10,1);
  pb::bytes(t,1,p);
  return t;
}
inline std::optional<Bytes> extract(Address a,View raw) {
  a.check();
  pb::Message p(raw);
  if (p.num(1,5)!=a.peer || p.num(2,5)!=a.local || p.num(3)!=a.channel ||
      p.num(14) || !p.has(4) || p.has(5)) return {};
  pb::Message data(p.data(4));
  if (data.num(1)!=256) return {};
  auto payload=data.data(2);
  require(payload.size()>header && payload.size()<=mtu);
  return Bytes(payload.begin(),payload.end());
}

class Meshtastic final:public TransportHAL::MeshPort {
  Radio& io;
  const Address addr;
  bool ready=false;
  std::deque<Bytes> pending;
  Deadline earliest{};
  std::uint32_t next=random_id();
  // Refuse stale startup state and any radio reconfiguration during a session.
  bool process(Deadline until,std::uint32_t ack) {
    auto raw=io.read_packet(until);
    if (!raw) return false;
    pb::Message msg(*raw);
    msg.oneof(2);
    require(!msg.has(3) && !msg.has(5) && !msg.has(7) && !msg.has(8) && !msg.has(9) && !msg.has(10));
    if (msg.has(2)) {
      if (auto part=extract(addr,msg.data(2))) {
        require(pending.size()<384);
        pending.push_back(std::move(*part));
      }
    } else if (msg.has(11)) {
      pb::Message q(msg.data(11));
      if (ack && q.num(4)==ack) {
        require(q.num(1)==0);
        return true;
      }
    }
    return false;
  }
 public:
  Meshtastic(Radio& port,Address a):MeshPort(radio_limits),io(port),addr(a) { addr.check(); }
  Meshtastic(const Meshtastic&)=delete;
  void start() {
    require(!ready);
    Bytes request;
    auto cookie=random_id();
    pb::number(request,3,cookie);
    io.write_packet(request);
    bool local=false,network=false,lora=false,mqtt=false,channel=false;
    auto until=Clock::now()+90s;
    while (Clock::now()<until) {
      auto raw=io.read_packet(until);
      if (!raw) continue;
      pb::Message m(*raw);
      m.oneof(2);
      if (m.has(3)) {
        require(!local && pb::Message(m.data(3)).num(1)==addr.local);
        local=true;
      } else if (m.has(5)) {
        pb::Message cfg(m.data(5)); cfg.oneof(1);
        if (cfg.has(4)) {
          pb::Message net(cfg.data(4));
          require(!network && !net.num(1) && !net.num(6));
          network=true;
        } else if (cfg.has(6)) {
          pb::Message rf(cfg.data(6));
          require(!lora && rf.num(7)==1 && rf.num(9)==1 && !rf.num(6,5) &&
                  !rf.num(12) && !rf.num(14,5) && rf.num(104)==1 && !rf.num(105));
          lora=true;
        }
      } else if (m.has(9)) {
        pb::Message mod(m.data(9)); mod.oneof(1);
        if (mod.has(1)) {
          pb::Message mq(mod.data(1));
          require(!mqtt && !mq.num(1) && !mq.num(9));
          mqtt=true;
        }
      } else if (m.has(10)) {
        pb::Message ch(m.data(10));
        if (ch.num(1)==addr.channel) {
          pb::Message settings(ch.data(2));
          require(!channel && (ch.num(3)==1 || ch.num(3)==2) &&
                  !settings.num(5) && !settings.num(6));
          channel=true;
        }
      } else if (m.has(7)) {
        require(m.num(7)==cookie && local && network && lora && mqtt && channel);
        ready=true;
        return;
      } else if (m.has(8)) require(!local);
    }
    throw std::runtime_error("radio configuration timeout");
  }
  void send_fragment(View part) override {
    require(std::exchange(ready,false));
    while (Clock::now()<earliest) (void)process(earliest,0);
    auto id=next++;
    io.write_packet(packet(addr,part,id));
    earliest=Clock::now()+5s;
    auto until=Clock::now()+30s;
    while (Clock::now()<until) if (process(until,id)) { ready=true; return; }
    throw std::runtime_error("radio queue timeout");
  }
  std::optional<Bytes> read_fragment() override {
    require(std::exchange(ready,false));
    if (pending.empty()) (void)process(Clock::now()+500ms,0);
    ready=true;
    if (pending.empty()) return {};
    auto part=std::move(pending.front());
    pending.pop_front();
    return part;
  }
};

// Only a previously confirmed, independently paired D2b session can carry
// committee traffic. Radio node numbers and channel keys are never identities.
class Control {
  TransportHAL::MeshPort& port;
  direct::DirectSession& dm;
  Assembly inbox{20min};
  void check() const {
    require(port.limits.medium==qos::Medium::lora && port.limits.mtu>=mtu &&
            dm.is_key_confirmed() && !dm.is_superseded() && !dm.is_terminated());
  }
 public:
  Control(TransportHAL::MeshPort& p,direct::DirectSession& session):port(p),dm(session) { check(); }
  bool notification(const Digest& peer,View wire) {
    check();
    require(peer==dm.peer_device_id() && direct::verify_sld2m_has_no_public_signature(wire) &&
            wire.size()>41 && crypto::ct_equal(wire.subspan(9,32),dm.session_id()));
    for (auto& f:fragment(wire,mtu)) { check(); port.send_fragment(f); }
    return true;
  }
  void send(Flow f,View body) {
    check();
    require(f>=Flow::heartbeat && f<=Flow::trace && f!=Flow::recovery && !body.empty() && body.size()<=48000);
    Bytes b{'S','G','D','1',static_cast<Byte>(f)};
    append(b,body);
    notification(dm.peer_device_id(),dm.encrypt_message(b));
  }
  void offer(const fast::Round& r,const fast::Offer& v) {
    require(direct::derive_device_id(r.source.roster.key(v.from))==dm.local_device_id() &&
            direct::derive_device_id(r.target.roster.key(v.to))==dm.peer_device_id());
    (void)fast::verify(r,v);
    send(Flow::handoff,fast::encode(v));
  }
  void receive_offer(const fast::Round& r,fast::Recipient& node,View body) {
    auto v=fast::decode(r,body);
    require(direct::derive_device_id(r.source.roster.key(v.from))==dm.peer_device_id() &&
            direct::derive_device_id(r.target.roster.key(v.to))==dm.local_device_id());
    node.accept(v);
  }
  bool poll(const Circuit::Dispatch& handle) {
    check();
    auto part=port.read_fragment();
    if (!part) return false;
    auto wire=inbox.put(*part,mtu);
    if (!wire) return false;
    auto opened=dm.decrypt_message(*wire);
    auto b=opened.plaintext.view();
    require(b.size()>5);
    Digest notice_id{};
    View inner_sgr2{};
    if (recovery::decode_sgr2_notice_envelope(b, notice_id, inner_sgr2) &&
        inner_sgr2.size()>=4 && crypto::ct_equal(inner_sgr2.first(4),label("SGR2"))) {
      handle(Flow::recovery,inner_sgr2);
    } else if (crypto::ct_equal(b.first(4),label("SGR2"))) {
      handle(Flow::recovery,b);
    } else {
      auto f=static_cast<Flow>(b[4]);
      require(crypto::ct_equal(b.first(4),label("SGD1")) && f>=Flow::heartbeat &&
              f<=Flow::trace && f!=Flow::recovery);
      handle(f,b.subspan(5));
    }
    return true;
  }
};
} // namespace sealed::research::mesh915
