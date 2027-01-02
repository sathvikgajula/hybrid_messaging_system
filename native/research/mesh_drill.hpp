#pragma once
#include "mesh.hpp"
#include <ctime>

// A disposable, veto-only integration exercise. No real enrollment, user
// content, recovery approvals, rotation, or persistent credentials.
namespace sealed::research::mesh915 {
class Drill {
  TransportHAL::MeshPort& link;
  Assembly assembly{20min};
  void transmit(View bytes) {
    for (auto& f:fragment(bytes,mtu)) link.send_fragment(f);
  }
  Bytes receive() {
    auto until=Clock::now()+20min;
    while (Clock::now()<until) {
      if (auto f=link.read_fragment()) if (auto b=assembly.put(*f,mtu)) return *b;
    }
    throw std::runtime_error("radio exchange timeout");
  }
  void await_control(Control& c,const Circuit::Dispatch& on_message) {
    auto until=Clock::now()+20min;
    while (Clock::now()<until) if (c.poll(on_message)) return;
    throw std::runtime_error("control timeout");
  }
 public:
  explicit Drill(TransportHAL::MeshPort& p):link(p) {
    require(p.limits.medium==qos::Medium::lora && p.limits.mtu>=mtu);
  }
  void run(bool responder,const std::function<bool(const std::string&)>& confirm) {
    using namespace direct;
    auto root=Key::generate(),device=Key::generate();
    auto vk=root.export_public(),dv=device.export_public();
    auto account=derive_account_id(vk),id=derive_device_id(dv);
    if (!responder) transmit(vk);
    auto peer=receive();
    require(peer.size()==vk.size() && peer!=vk);
    (void)crypto::VerificationKey::import_raw(peer);
    if (responder) transmit(vk);
    require(confirm(recovery::compute_safety_number(account,vk,derive_account_id(peer),peer)));
    auto now=std::time(nullptr);
    require(now>60);
    auto cert=issue_device_credential(account,id,{},id,0,0,now-60,now+3600,{},vk,dv,root);
    const Bytes hello{'M','V','D','1'};
    using recovery::Decision;
    if (responder) {
      PrekeyStore store;
      (void)store.generate_spk(1);
      (void)store.generate_opks(1,1);
      transmit(store.export_bundle(id,cert,device,1,now-60,now+3600));
      auto wire=receive();
      auto accepted=DirectSession::accept(id,cert,store,wire,peer,{},std::time(nullptr));
      require(crypto::ct_equal(accepted.dm0_plaintext.view(),hello));
      transmit(accepted.session.encrypt_message(dv));
      Control c(link,accepted.session);
      await_control(c,[&](Flow flow,View msg) {
        require(flow==Flow::recovery && msg.size()>=4 && crypto::ct_equal(msg.first(4),label("SGR2")));
        c.send(Flow::veto,device.sign(msg,decision_context(Decision::device_veto)));
      });
      return;
    }
    auto bundle=receive();
    auto init=DirectSession::initiate(id,cert,device,bundle,peer,{},hello,std::time(nullptr));
    transmit(init.init_wire);
    auto response=init.session.decrypt_message(receive());
    auto remote=response.plaintext.view();
    require(response.key_confirmed_now && remote.size()==direct::kMlDsaPkBytes &&
            derive_device_id(remote)==init.session.peer_device_id());
    Control c(link,init.session);
    auto rec=crypto::RecoverySigningKey::generate();
    auto successor=Key::generate();
    auto time=static_cast<std::uint64_t>(std::time(nullptr));
    auto anchor=recovery::create_recovery_anchor(account,root,rec,time);
    auto pin=recovery::PeerIdentityPin::from_anchor(anchor);
    auto proposal=recovery::create_root_recovery(account,1,vk,successor,rec,time,time+10*86400,"radio drill");
    recovery::GuardianPolicy policy{{Key::generate().export_public(),Key::generate().export_public()},
                                   2,Key::generate().export_public(),{Bytes(remote.begin(),remote.end())}};
    using Gate=recovery::GuardedRecovery<>;
    Gate gate(pin,policy,proposal,time);
    gate.notify([&](auto&){return &init.session;},
      [&](auto& dest,View b){return c.notification(dest,b);},time);
    require(gate.state()==Gate::State::notifying && gate.enqueued_count()==1);
    await_control(c,[&](Flow flow,View sig) {
      require(flow==Flow::veto);
      gate.submit(Decision::device_veto,0,sig,static_cast<std::uint64_t>(std::time(nullptr)));
    });
    require(gate.state()==Gate::State::vetoed);
  }
};
} // namespace sealed::research::mesh915
