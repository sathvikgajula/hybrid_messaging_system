#include "epoch_security.hpp"
#include "mesh.hpp"
#include <deque>
#include <iostream>
using namespace sealed::research;
using namespace sealed::research::grid;
namespace {
template<class Fn> void rejects(Fn f) {
  try { f(); } catch (const std::exception&) { return; }
  throw std::runtime_error("expected rejection");
}

// Test-only doubles for contracts with no physical devices attached.
struct Board final : HardwareHAL, Verifier, TransportHAL {
  bool up=true, panel=true, bound=true, qkd=true, oam=true, authorized=true;
  unsigned closed=0;
  std::deque<Bytes> frames;
  Bytes attest(const Binding& b) override { return Bytes(b.nonce.begin(),b.nonce.end()); }
  Assurance verify(const Binding& b,View quote) override {
    require(sealed::crypto::ct_equal(quote,b.nonce));
    Assurance a{b,true,true,true,true,true,true,true,panel,true,true,true,true,true};
    a.graphics={true,true,true,PeerFabric::absent,DisplayLink::hdcp23_displayport,panel,true,true};
    if (!bound) a.bound.nonce={};
    return a;
  }
  bool healthy(const Binding&) const noexcept override { return up; }
  bool present_enclave_surface(const Binding&,Handle) override { return panel; }
  void destroy_session(const Binding&) noexcept override { ++closed; }
  sealed::qos::Budget capabilities(Band band) const noexcept override {
    using namespace sealed::qos;
    if (mesh(band)) return {Medium::lora,120,300,60000,100,Power::battery};
    return {Medium::directional,band==Band::lwir8_12um?256u:512u,2000000,20,10000,Power::external};
  }
  bool permitted_and_isolated(const Binding&,const Link&) override { return authorized; }
  PhysicalLease bind(const Binding& b,const Link& l) override {
    return {b,l,{3},{4},265,true,qkd,true,true,true,oam,1,{5},true};
  }
  bool current(const PhysicalLease&) override { return qkd && oam; }
  void release(const PhysicalLease&) noexcept override {}
  bool enqueue(const PhysicalLease& lease,View part) override {
    require(part.size()<=lease.route.limits.mtu);
    frames.emplace_back(part.begin(),part.end()); return true;
  }
  std::optional<Bytes> receive(const PhysicalLease&) override {
    if(frames.empty()) return {};
    auto f=std::move(frames.back()); frames.pop_back(); return f;
  }
};
struct Proofs final:EpochProvider {
  bool witness=false;
  unsigned uses=0;
  bool verify_agreement(const Transition&,View) override { return true; }
  bool verify_quantum_one_shot(const Transition&,View) override { return true; }
  bool verify_extractable_witness(const Transition&,View) override { return witness; }
  Handle advance_and_unwrap_inside_enclave(const Transition&,View,View) override { ++uses; return {1}; }
};
struct Computation final:BlindClient,Remote {
  bool ok=false;
  unsigned cleared=0,opened=0;
  Handle qotp_hide_topology_and_trap(const Job&,Handle) override { return {2}; }
  Handle run(Handle input,Digest token) override {
    require(input==Handle{2} && token!=Digest{}); return {3};
  }
  bool verify_all_traps(const Job&,Handle) override { return ok; }
  Handle unblind_in_enclave(const Job&,Handle) override { ++opened; return {4}; }
  void erase_job(const Job&) noexcept override { ++cleared; }
};
void limits() {
  Assembly a;
  using Clock=std::chrono::steady_clock;
  auto now=Clock::now();
  auto frames=fragment(Bytes(500,7),96);
  require(!a.put(frames[0],96,now));
  require(!a.put(frames[0],96,now));
  auto tampered=frames[0];
  tampered.back()^=1;
  rejects([&]{a.put(tampered,96,now);});
  auto other=fragment(Bytes(12,9),96);
  rejects([&]{a.put(other[0],96,now);});
  require(a.put(other[0],96,now+std::chrono::seconds(61))==Bytes(12,9));
  other[0].back()^=1;
  rejects([&]{a.put(other[0],96);});
  rejects([&]{a.put(Bytes(35),96);});
  rejects([&]{fragment(Bytes(65536),96);});
  rejects([&]{decode(Bytes(4000));});
}
void exercise() {
  using namespace sealed;
  using namespace sealed::direct;
  auto owner=Key::generate(), alice=Key::generate(), bob=Key::generate();
  auto root=owner.export_public();
  auto cert=[&](const Key& k) {
    auto vk=k.export_public();
    auto id=derive_device_id(vk);
    return issue_device_credential(derive_account_id(root),id,{},id,0,0,1000,3000,{},root,vk,owner);
  };
  auto a=derive_device_id(alice.export_public()), b=derive_device_id(bob.export_public());
  PrekeyStore keys;
  (void)keys.generate_spk(1);
  (void)keys.generate_opks(1,1);
  auto bob_cert=cert(bob);
  auto bundle=keys.export_bundle(b,bob_cert,bob,1,1000,3000);
  auto init=DirectSession::initiate(a,cert(alice),alice,bundle,root,{},Bytes{1},2000);
  auto acc=DirectSession::accept(b,bob_cert,keys,init.init_wire,root,{},2000);
  auto& tx=init.session;
  auto& rx=acc.session;
  Board board;
  rejects([&]{ProtectedSession bad(board,board,tx);});
  (void)tx.decrypt_message(rx.encrypt_message(Bytes{2}));
  board.panel=false;
  rejects([&]{ProtectedSession bad(board,board,tx);});
  board.panel=true; board.bound=false;
  rejects([&]{ProtectedSession bad(board,board,tx);});
  board.bound=true;
  require(board.closed==3);
  ProtectedSession first(board,board,tx),second(board,board,rx);
  first.present({1});
  Link slow{Band::mesh915,Beam::airy,Cell::cesium,board.capabilities(Band::mesh915)};
  Link fast{Band::j220_330GHz,Beam::bessel,Cell::rubidium,board.capabilities(Band::j220_330GHz)};
  auto invalid=slow;
  invalid.limits=fast.limits;
  rejects([&]{check_link(invalid);});
  invalid=fast;
  invalid.limits.sustained_bps=80000;
  rejects([&]{check_route(Flow::video,invalid);});
  check_route(Flow::audio,invalid);
  rejects([&]{board.bind(first.checked(),fast).validate(first.checked(),invalid);});
  invalid.limits.duty=0;
  rejects([&]{check_link(invalid);});
  auto bad_lease=board.bind(first.checked(),fast);
  bad_lease.hop_period_us=0;
  rejects([&]{bad_lease.validate(first.checked(),fast);});
  bad_lease=board.bind(first.checked(),slow);
  bad_lease.optical_cell={};
  rejects([&]{bad_lease.validate(first.checked(),slow);});
  bad_lease=board.bind(first.checked(),slow);
  bad_lease.wavelength_nm=850;
  rejects([&]{bad_lease.validate(first.checked(),slow);});
  bad_lease=board.bind(first.checked(),slow);
  rejects([&]{bad_lease.validate(second.checked(),slow);});
  Circuit out(first,board,tx,slow),in(second,board,rx,slow);
  Circuit stream(first,board,tx,fast),sink(second,board,rx,fast);
  auto drain=[&](Circuit& c,Flow expected,auto consume) {
    unsigned delivered=0;
    while (!board.frames.empty()) c.poll([&](Flow f,View body) {
      require(f==expected); consume(body); ++delivered;
    });
    require(delivered==1);
  };
  rejects([&]{out.send(Flow::video,Bytes{1});});
  rejects([&]{stream.send(Flow::veto,Bytes{1});});
  auto g1=Key::generate(), g2=Key::generate();
  auto roster=[&](Key& leader,Byte tag) {
    Digest ceremony{tag};
    auto spare=Key::generate();
    return Roster(root,ceremony,{pair(owner,leader,ceremony),pair(owner,g1,ceremony),
                                pair(owner,g2,ceremony),pair(owner,spare,ceremony)});
  };
  Epoch epoch{roster(alice,1),1,1,{3}};
  Plan p(epoch,roster(bob,2),{1,2});
  rejects([&]{EpochRelease premature(p,Bytes{1});});
  for (auto side:{Side::source,Side::successor}) {
    p.accept(p.sign(side,1,side==Side::source?alice:bob));
    p.accept(p.sign(side,2,g1)); p.accept(p.sign(side,3,g2));
  }
  NvidiaPath gpu{true,true,true,PeerFabric::nvlink_authenticated_encrypted,
                 DisplayLink::hdcp23_displayport,true,true,true};
  require(gpu.complete());
  gpu.protected_scanout=false;
  require(!gpu.complete());
  gpu.protected_scanout=true; gpu.fabric=PeerFabric::unknown;
  require(!gpu.complete());
  struct ToyCircuit final:PublicCircuit {
    Index preimage_bytes() const override { return 2; }
    Digest evaluate(View x) const override { return crypto::sha256(x); }
  } crs;
  Bytes sig{128,7};
  require(verify_bit(crs,crs.evaluate(sig),1,sig) && !verify_bit(crs,crs.evaluate(sig),0,sig));
  AffineRelation rel{{1},{{1,1,0}},{{0,1,1}},{1,0,1},{1}};
  require(rel.verify({1},Bytes{0},Bytes{0,0,0}));
  require(!rel.verify({1},Bytes{1},Bytes{0,0,0}) && !rel.verify({2},Bytes{0},Bytes{0,0,0}));
  rel.B=rel.A;
  require(!rel.verify({1},Bytes{0},Bytes{1,0,1}));
  struct TestState final:QuantumState {
    Bytes measure(const Digest&) override { throw std::runtime_error("measurement failed"); }
  } state;
  struct TestRatchet final:RatchetHardware {
    std::uint64_t counter=1;
    bool attest_tip(const Transition&,std::uint64_t c,View) override { return c==counter; }
    RatchetResult advance(const Transition& t,std::uint64_t c,View) override {
      require(c==counter);
      return {authorization(t),++counter,{5}};
    }
  } chip;
  HardwareRatchet once(p,sig),race(p,sig);
  rejects([&]{ state.sign_once(once.binding()); });
  rejects([&]{ state.sign_once(once.binding()); });
  require(once.advance(chip,sig,sig)==Handle{5});
  rejects([&]{ once.advance(chip,sig,sig); });
  rejects([&]{ race.advance(chip,sig,sig); });
  struct Queue final:TransportHAL::MeshPort {
    Queue():MeshPort(mesh915::radio_limits) {}
    std::deque<Bytes> pending;
    void send_fragment(View v) override { pending.emplace_back(v.begin(),v.end()); }
    std::optional<Bytes> read_fragment() override {
      require(!pending.empty());
      auto v=std::move(pending.back()); pending.pop_back(); return v;
    }
  } radio;
  mesh915::Control left(radio,tx),right(radio,rx);
  auto round=research::fast::Round::handoff(p);
  research::fast::Share old{epoch.id(),1,F(37)};
  research::fast::Dealer donor(round,1,alice,&old);
  research::fast::Recipient recipient(round,1);
  rejects([&]{ left.offer(round,donor.send(2)); });
  left.offer(round,donor.send(1));
  bool got=false;
  while (!radio.pending.empty()) right.poll([&](Flow flow,View msg) {
    require(flow==Flow::handoff && !got);
    right.receive_offer(round,recipient,msg);
    got=true;
  });
  require(got);
  Handoff h(p,1);
  auto packet=reduce(p,{epoch.id(),1,Poly{F(1),F(2),F(3)}},1,alice);
  require(send_packet(out,p,packet) && board.frames.size()>32);
  auto replay=board.frames;
  drain(in,Flow::handoff,[&](View w){receive_packet(in,p,h,w);});
  board.frames=std::move(replay);
  rejects([&]{while (!board.frames.empty()) in.poll([](auto,auto){});});
  require(board.frames.empty());
  auto alert=label("SGR1synthetic-notice");
  auto wire=tx.encrypt_message(alert);
  require(out.notification(b,wire));
  drain(in,Flow::recovery,[&](View msg){require(crypto::ct_equal(alert,msg));});
  auto secret=crypto::random_secret(48);
  require(stream.send(Flow::call_setup,secret.view()));
  media_call::CallId call{1};
  media_call::CallParticipant caller(call,tx.session_id(),a,1),callee(call,rx.session_id(),b,2);
  caller.install_local_epoch(1,secret.view());
  drain(sink,Flow::call_setup,[&](View msg){callee.install_peer_epoch(1,a,1,msg);});
  auto media=[&](Flow f,const auto& encrypted,const auto& payload) {
    require(stream.send_media(encrypted));
    drain(sink,f,[&](View msg){
      auto plain=callee.decrypt_packet(msg);
      require(plain && plain->payload==payload);
    });
  };
  Bytes audio(120,1),video(920,2);
  media(Flow::audio,caller.encrypt_audio_frame(audio,20),audio);
  media(Flow::video,caller.encrypt_video_frame(video,40,true).at(0),video);
  caller.end_call(); callee.end_call();
  EpochRelease gate(p,wire);
  Proofs proofs;
  rejects([&]{gate.release(proofs,wire,wire,wire,wire);});
  proofs.witness=true;
  rejects([&]{gate.release(proofs,wire,wire,wire,wire);});
  require(proofs.uses==0);
  EpochRelease fresh(p,wire);
  require(fresh.release(proofs,wire,wire,wire,wire)==Handle{1} && proofs.uses==1);
  rejects([&]{fresh.release(proofs,wire,wire,wire,wire);});
  Computation q;
  rejects([&]{delegate(first,q,q,{9},{1},128);});
  require(q.cleared==1 && q.opened==0);
  q.ok=true;
  require(delegate(first,q,q,{9},{1},128)==Handle{4} && q.cleared==2);
  Link infrared{Band::lwir8_12um,Beam::airy,Cell::cesium,board.capabilities(Band::lwir8_12um)};
  Link other{Band::mesh868,Beam::bessel,Cell::rubidium,board.capabilities(Band::mesh868)};
  for (auto l:{infrared,other}) {
    Circuit send(first,board,tx,l),recv(second,board,rx,l);
    auto f=mesh(l.band)?Flow::veto:Flow::text;
    require(send.send(f,label("dispatch")));
    drain(recv,f,[](View body){require(crypto::ct_equal(body,label("dispatch")));});
  }
  board.oam=false;
  rejects([&]{stream.send(Flow::audio,audio);});
  board.oam=true;
  rejects([&]{first.present({1});});
  board.qkd=false;
  rejects([&]{in.poll([](auto,auto){});});
  require(board.frames.empty());
  std::cout<<"D2b handoff and notification, SFrame audio/video, HAL failure checks passed\n";
}
}
int main() try { limits(); exercise(); }
catch(const std::exception& e) { std::cerr<<e.what()<<'\n';return 1; }
