#pragma once

// Research contracts. No production driver or permissive default implementation.
#include "committee.hpp"
#include "sealed/guarded_recovery.hpp"
#include "sealed/link_budget.hpp"
#include "sealed/media_call.hpp"
#include <chrono>

namespace sealed::research::grid {
using Handle = Digest; // opaque, provider-scoped capability, never raw key material
inline Digest challenge() {
  auto bytes=crypto::random_secret(32);
  Digest d{};
  std::copy(bytes.view().begin(),bytes.view().end(),d.begin());
  require(d!=Digest{});
  return d;
}

// C. A backend must validate the agreed epoch certificate, one-shot authorization
// and witness relation, then compare-and-advance an external rollback-resistant tip.
// Absence of any dependency means no release. There is no classical decryption path.
struct Transition {
  Digest previous, next, statement, nonce;
  bool operator==(const Transition&) const = default;
};
class EpochProvider {
 public:
  virtual ~EpochProvider()=default;
  virtual bool verify_agreement(const Transition&, View certificate)=0;
  virtual bool verify_quantum_one_shot(const Transition&, View signature)=0;
  virtual bool verify_extractable_witness(const Transition&, View witness)=0;
  virtual Handle advance_and_unwrap_inside_enclave(const Transition&, View encrypted_share,
                                                   View witness)=0;
};
class EpochRelease {
  const Transition request;
  bool spent=false;
 public:
  EpochRelease(const Plan& plan, View sealed_share)
      : request{plan.before.id(),plan.after.id(),crypto::sha256(sealed_share),challenge()} {
    require(plan.approved() && !sealed_share.empty() && sealed_share.size()<=crypto::record_limit);
  }
  EpochRelease(const EpochRelease&)=delete;
  const Transition& binding() const { return request; }
  Handle release(EpochProvider& provider,View sealed_share,View certificate,View signature,View witness) {
    require(!std::exchange(spent,true));
    for (auto b:{sealed_share,certificate,signature,witness})
      require(!b.empty() && b.size()<=crypto::record_limit);
    require(crypto::sha256(sealed_share)==request.statement &&
            provider.verify_agreement(request,certificate) &&
            provider.verify_quantum_one_shot(request,signature) &&
            provider.verify_extractable_witness(request,witness));
    auto result=provider.advance_and_unwrap_inside_enclave(request,sealed_share,witness);
    require(result!=Handle{});
    return result;
  }
};

// D. Evidence verification belongs to the relying party, independent of device claims.
// A verifier must authenticate the platform chain, nonce, measurements and revocation
// status before returning a report. No checkbox, environment or vendor-string adapter.
struct Binding {
  Digest session, peer, nonce;
  bool operator==(const Binding&) const = default;
};
enum class PeerFabric { unknown, absent, nvlink_authenticated_encrypted };
enum class DisplayLink { unknown, hdcp23_displayport, hdcp23_hdmi };
struct NvidiaPath {
  bool production_cc=false, protected_pcie=false, verified_vram_encryption=false;
  PeerFabric fabric=PeerFabric::unknown;
  DisplayLink link=DisplayLink::unknown;
  bool authenticated_sink=false, protected_scanout=false, capture_blocked=false;
  bool complete() const {
    return production_cc && protected_pcie && verified_vram_encryption &&
      (fabric==PeerFabric::absent || fabric==PeerFabric::nvlink_authenticated_encrypted) &&
      (link==DisplayLink::hdcp23_displayport || link==DisplayLink::hdcp23_hdmi) &&
      authenticated_sink && protected_scanout && capture_blocked;
  }
};
struct Assurance {
  Binding bound;
  bool read_only_tmpfs=false, no_swap_or_hibernate=false, locked_no_dump=false;
  bool boot_puf_memory=false, tamper_response=false, confidential_gpu=false;
  bool isolated_capture_and_scanout=false, protected_panel_link=false;
  bool constant_time_pq=false, randomized_jitter=false, active_3d_shield=false;
  bool no_public_network=false, off_grid_only=false;
  NvidiaPath graphics{};
  bool complete() const {
    return read_only_tmpfs && no_swap_or_hibernate && locked_no_dump &&
           boot_puf_memory && tamper_response && confidential_gpu &&
           isolated_capture_and_scanout && protected_panel_link &&
           constant_time_pq && randomized_jitter && active_3d_shield &&
           no_public_network && off_grid_only && graphics.complete();
  }
};
class HardwareHAL {
 public:
  virtual ~HardwareHAL()=default;
  virtual Bytes attest(const Binding&)=0;
  virtual bool healthy(const Binding&) const noexcept=0;
  virtual bool present_enclave_surface(const Binding&,Handle surface)=0;
  virtual void destroy_session(const Binding&) noexcept=0;
};
class Verifier {
 public:
  virtual ~Verifier()=default;
  virtual Assurance verify(const Binding&, View evidence)=0;
};
class ProtectedSession {
  HardwareHAL& hw;
  const Binding binding;
  bool live=true;
 public:
  ProtectedSession(HardwareHAL& h,Verifier& v,const direct::DirectSession& dm)
      : hw(h),binding{dm.session_id(),dm.peer_device_id(),challenge()} {
    try {
      require(dm.is_key_confirmed() && binding.session!=Digest{} && binding.peer!=Digest{});
      auto quote=hw.attest(binding);
      require(!quote.empty() && quote.size()<=65536);
      auto report=v.verify(binding,quote);
      require(report.bound==binding && report.complete() && hw.healthy(binding));
    } catch (...) { close(); throw; }
  }
  ProtectedSession(const ProtectedSession&)=delete;
  ~ProtectedSession(){ close(); }
  void close() noexcept {
    if (std::exchange(live,false)) hw.destroy_session(binding);
  }
  const Binding& checked() {
    if (!live || !hw.healthy(binding)) {
      close(); throw std::runtime_error("protected path lost");
    }
    return binding;
  }
  void present(Handle surface) {
    try { require(surface!=Handle{} && hw.present_enclave_surface(checked(),surface)); }
    catch (...) { close(); throw; }
  }
};

// E. The board must validate region, power, exposure, duty cycle and eye safety.
// Frequency ranges identify required driver classes, not permission to transmit.
enum class Band { mesh868, mesh915, j220_330GHz, lwir8_12um };
enum class Beam { airy, bessel };
enum class Cell { cesium, rubidium };
struct Link {
  Band band;
  Beam wavefront;
  Cell vapor;
  qos::Budget limits;
  bool operator==(const Link&) const = default;
};
enum class Flow : Byte { heartbeat=1, handoff, recovery, veto, trace, text, call_setup, audio, video, blind };
inline bool mesh(Band b) { return b==Band::mesh868 || b==Band::mesh915; }
inline void check_link(const Link& l) {
  require((mesh(l.band) || l.band==Band::j220_330GHz || l.band==Band::lwir8_12um) &&
          (l.wavefront==Beam::airy || l.wavefront==Beam::bessel) &&
          (l.vapor==Cell::cesium || l.vapor==Cell::rubidium) &&
          l.limits.valid() && l.limits.mtu>=80 && l.limits.mtu<=4096 &&
          l.limits.medium==(mesh(l.band)?qos::Medium::lora:qos::Medium::directional));
}
inline void check_route(Flow f,const Link& l) {
  check_link(l);
  require(f>=Flow::heartbeat && f<=Flow::blind && mesh(l.band)==(f<=Flow::trace));
  const auto mode=l.limits.mode(l.limits.sustained_bps);
  if (f==Flow::audio) require(l.limits.allows(qos::Traffic::opus,mode));
  if (f==Flow::video) require(l.limits.allows(qos::Traffic::video,mode));
}
// Provider-owned state. Modes and keys stay below the boundary. A live lease
// must cover both endpoints and this channel, including its QKD authentication.
struct PhysicalLease {
  Binding channel;
  Link route;
  Handle lease_id, qkd_key;
  unsigned wavelength_nm=0;
  bool authenticated=false, finite_key_accepted=false, bound_to_link=false;
  bool meshcore=false, metasurface=false, oam_bound_to_session=false;
  unsigned hop_period_us=0;
  Handle optical_cell{};
  bool calibrated=false;
  void validate(const Binding& b,const Link& l) const {
    check_link(l);
    require(channel==b && route==l && lease_id!=Handle{} && qkd_key!=Handle{} &&
            wavelength_nm>=200 && wavelength_nm<=280 &&
            authenticated && finite_key_accepted && bound_to_link);
    if (mesh(l.band)) require(meshcore);
    else require(metasurface && oam_bound_to_session && hop_period_us>0 && hop_period_us<1000);
    if (l.band!=Band::lwir8_12um) require(optical_cell!=Handle{} && calibrated);
  }
};
class TransportHAL {
 public:
  // Concrete low-bandwidth radios implement only this packet capability.
  // They cannot create a PhysicalLease or satisfy the strict profile on their own.
  struct MeshPort {
    const qos::Budget limits;
    explicit MeshPort(qos::Budget b):limits(b) {
      require(b.valid() && b.sparse() && b.mtu>=80 && b.mtu<=4096);
    }
    virtual ~MeshPort()=default;
    virtual void send_fragment(View)=0;
    virtual std::optional<Bytes> read_fragment()=0;
  };
  virtual ~TransportHAL()=default;
  virtual qos::Budget capabilities(Band) const noexcept=0;
  virtual bool permitted_and_isolated(const Binding&,const Link&)=0;
  // Bind a region-approved mesh or wavefront profile, session-keyed mode schedule,
  // calibrated optical cell for RF, and a fresh authenticated UV-C key handle.
  virtual PhysicalLease bind(const Binding&,const Link&)=0;
  virtual bool current(const PhysicalLease&)=0;
  virtual bool enqueue(const PhysicalLease&,View fragment)=0;
  virtual std::optional<Bytes> receive(const PhysicalLease&)=0;
  virtual void release(const PhysicalLease&) noexcept=0;
};

// Fragment one D2b ciphertext. Header is an untrusted grouping aid. Authentication
// and replay rejection happen at the existing D2b receiver, before dispatch.
inline constexpr Index header=36, limit=65535;
inline std::vector<Bytes> fragment(View wire,Index mtu) {
  require(mtu>=80 && mtu<=4096 && !wire.empty() && wire.size()<=limit);
  const auto id=crypto::sha256(wire);
  std::vector<Bytes> out;
  for (Index off=0;off<wire.size();off+=mtu-header) {
    Bytes frame;
    append(frame,id);
    codec::append_u16(frame,static_cast<std::uint16_t>(wire.size()));
    codec::append_u16(frame,static_cast<std::uint16_t>(off));
    append(frame,wire.subspan(off,std::min(mtu-header,wire.size()-off)));
    out.push_back(std::move(frame));
  }
  return out;
}
class Assembly {
  using Clock=std::chrono::steady_clock;
  Digest id{};
  Bytes buffer;
  std::vector<bool> seen;
  Index received=0, stride=0;
  Clock::time_point expires{};
 public:
  const std::chrono::seconds lifetime;
  explicit Assembly(std::chrono::seconds ttl=std::chrono::seconds(60)):lifetime(ttl) {
    require(ttl.count()>0 && ttl<=std::chrono::minutes(20));
  }
  std::optional<Bytes> put(View frame,Index mtu,Clock::time_point now=Clock::now()) {
    require(mtu>=80 && mtu<=4096 && frame.size()>header && frame.size()<=mtu);
    const Index total=256u*frame[32]+frame[33], off=256u*frame[34]+frame[35], step=mtu-header;
    require(off<total && off%step==0 && frame.size()-header==std::min(step,total-off));
    if (buffer.empty() || now>=expires) {
      std::copy_n(frame.begin(),32,id.begin());
      stride=step; received=0; buffer.assign(total,0);
      seen.assign((total+step-1)/step,false);
      expires=now+lifetime;
    }
    require(stride==step && total==buffer.size() && crypto::ct_equal(id,frame.first(32)));
    auto part=frame.subspan(header);
    auto dest=std::span<Byte>(buffer).subspan(off,part.size());
    if (seen[off/step]) {
      require(crypto::ct_equal(dest,part));
      return {};
    }
    std::copy(part.begin(),part.end(),dest.begin());
    seen[off/step]=true;
    received+=part.size();
    if (received!=total) return {};
    auto wire=std::exchange(buffer,Bytes{});
    require(crypto::sha256(wire)==id);
    return wire;
  }
};

class Circuit {
  ProtectedSession& protected_session;
  TransportHAL& hal;
  direct::DirectSession& dm;
  const Link link;
  Assembly inbox;
  std::optional<PhysicalLease> lease;
  void release() noexcept {
    if (lease) { hal.release(*lease); lease.reset(); }
  }
  const PhysicalLease& active() {
    const auto& b=protected_session.checked();
    try {
      require(!dm.is_terminated() && !dm.is_superseded() && dm.is_key_confirmed() && dm.session_id()==b.session && dm.peer_device_id()==b.peer &&
              hal.capabilities(link.band)==link.limits && hal.permitted_and_isolated(b,link));
      if (!lease) lease=hal.bind(b,link);
      lease->validate(b,link);
      require(hal.current(*lease));
    } catch (...) { release(); protected_session.close(); throw; }
    return *lease;
  }
  bool transmit(View wire) {
    for (const auto& part:fragment(wire,link.limits.mtu))
      if (!hal.enqueue(active(),part)) return false;
    return true;
  }
 public:
  Circuit(ProtectedSession& s, TransportHAL& h, direct::DirectSession& d, Link l)
      :protected_session(s),hal(h),dm(d),link(l) { check_link(link); (void)active(); }
  Circuit(const Circuit&)=delete;
  ~Circuit(){ release(); }
  Digest local() const { return dm.local_device_id(); }
  Digest peer() const { return dm.peer_device_id(); }
  bool send_media(const media_call::EncryptedMediaPacket& packet) {
    const auto header_info=media_call::decode_media_header(packet.wire);
    require(header_info.track==packet.header.track);
    return send(header_info.track==media_call::TrackKind::audio?Flow::audio:Flow::video,packet.wire);
  }
  bool send(Flow flow,View payload) {
    check_route(flow,link);
    require(!payload.empty() && payload.size()<=48000);
    (void)active();
    crypto::Secret body(payload.size()+5);
    auto dst=body.writable();
    std::copy_n("SGD1",4,dst.begin()); dst[4]=static_cast<Byte>(flow);
    std::copy(payload.begin(),payload.end(),dst.begin()+5);
    return transmit(dm.encrypt_message(body.view()));
  }
  // Use as the synchronous queue callback for GuardedRecovery. Its SGR1 challenge
  // is already encrypted once. Keep that original record unchanged on retry.
  bool notification(const Digest& device,View wire) {
    require(mesh(link.band) && active().channel.peer==device && wire.size()>41 &&
            crypto::ct_equal(wire.first(5),label("SLD2M")) &&
            crypto::ct_equal(wire.subspan(9,32),dm.session_id()));
    return transmit(wire);
  }
  using Dispatch = std::function<void(Flow, View)>;
  bool poll(const Dispatch& dispatch) {
    auto f=hal.receive(active());
    if (!f) return false;
    auto wire=inbox.put(*f,link.limits.mtu);
    if (!wire) return false;
    (void)active();
    auto opened=dm.decrypt_message(*wire);
    auto p=opened.plaintext.view();
    require(p.size()>5);
    (void)active();
    if (crypto::ct_equal(p.first(4),label("SGR1"))) {
      check_route(Flow::recovery,link);
      dispatch(Flow::recovery,p);
    } else {
      require(crypto::ct_equal(p.first(4),label("SGD1")));
      auto flow=static_cast<Flow>(p[4]);
      check_route(flow,link);
      dispatch(flow,p.subspan(5));
    }
    return true;
  }
};

// Confidential transport of individual signed evaluations between pinned peers.
// Receivers validate the enclosing D2b session and the inner signed slot.
inline crypto::Secret encode(const Packet& p) {
  const auto& r=p.receipt;
  require(commit(p.values)==r.commitment);
  auto prefix=statement(r.slot,r.commitment);
  append(prefix,r.signature);
  crypto::Secret body(prefix.size()+66*p.values.size());
  std::copy(prefix.begin(),prefix.end(),body.writable().begin());
  for (Index i=0;i<p.values.size();++i)
    p.values[i].encode(body.writable().subspan(prefix.size()+66*i,66));
  return body;
}
inline Packet decode(View wire) {
  constexpr Index prefix=32+1+8+8+32+3309;
  require(wire.size()>prefix && wire.size()<=prefix+66*11 && (wire.size()-prefix)%66==0);
  Packet p{};
  auto& r=p.receipt;
  std::copy_n(wire.begin(),32,r.slot.plan.begin());
  r.slot.phase=static_cast<Phase>(wire[32]);
  Index offset=33;
  auto index=[&] {
    auto i=codec::read_u64(wire,offset);
    require(i && i<=32);
    return static_cast<Index>(i);
  };
  r.slot.sender=index(); r.slot.receiver=index();
  std::copy_n(wire.data()+offset,32,r.commitment.begin());
  std::copy_n(wire.data()+offset+32,r.signature.size(),r.signature.begin());
  for (Index i=prefix;i<wire.size();i+=66) p.values.push_back(F::decode(wire.subspan(i,66)));
  return p;
}
inline void check_peers(const Plan& plan,const Packet& p,const Digest& src,const Digest& dst) {
  require(direct::derive_device_id(signer(plan,p.receipt.slot))==src &&
          direct::derive_device_id(plan.after.roster.key(p.receipt.slot.receiver))==dst);
}
inline bool send_packet(Circuit& c,const Plan& plan,const Packet& p) {
  check_peers(plan,p,c.local(),c.peer());
  require(valid(plan,p.receipt));
  return c.send(Flow::handoff,encode(p).view());
}
inline void receive_packet(const Circuit& c,const Plan& plan,Handoff& h,View wire) {
  auto p=decode(wire);
  check_peers(plan,p,c.peer(),c.local());
  h.accept(std::move(p));
}

// F. Only a blinded handle may cross the remote boundary. Neither provider may
// materialize an unverified result in host memory. A new nonce per computation
// binds job, circuit, session and traps. Soundness is a provider obligation.
struct Job {
  Binding channel;
  Digest circuit, nonce;
  unsigned security_bits;
  bool operator==(const Job&) const = default;
};
class BlindClient {
 public:
  virtual ~BlindClient()=default;
  virtual Handle qotp_hide_topology_and_trap(const Job&, Handle private_input)=0;
  virtual bool verify_all_traps(const Job&, Handle response)=0;
  virtual Handle unblind_in_enclave(const Job&, Handle response)=0;
  virtual void erase_job(const Job&) noexcept=0;
};
class Remote {
 public:
  virtual ~Remote()=default;
  // The remote receives only padded blinded states and a random routing token.
  virtual Handle run(Handle blinded, Digest token)=0;
};
inline Handle delegate(ProtectedSession& s,BlindClient& client,Remote& node,
                       Digest circuit,Handle input,unsigned security_bits) {
  require(input!=Handle{} && circuit!=Digest{} && security_bits>=128 && security_bits<=256);
  Job job{s.checked(),circuit,challenge(),security_bits};
  struct Cleanup {
    BlindClient& c; const Job& j;
    ~Cleanup(){ c.erase_job(j); }
  } cleanup{client,job};
  auto masked=client.qotp_hide_topology_and_trap(job,input);
  require(masked!=Handle{} && masked!=input && s.checked()==job.channel);
  auto response=node.run(masked,job.nonce);
  require(response!=Handle{} && s.checked()==job.channel && client.verify_all_traps(job,response));
  require(s.checked()==job.channel);
  auto output=client.unblind_in_enclave(job,response);
  require(output!=Handle{} && s.checked()==job.channel);
  return output;
}
} // namespace sealed::research::grid
