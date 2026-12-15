#pragma once
#include "tpm_quote.hpp"
#include "test_team.hpp"
using namespace sealed::research::tpm;
namespace {
struct Rig {
  ESYS_CONTEXT* ctx=nullptr;
  ESYS_TR parent=none,nv=none,ak=none;
  Digest credential{};
  ~Rig(){ OPENSSL_cleanse(credential.data(),credential.size()); }
  HandleGuard load(const Blob& blob) {
    HandleGuard h(ctx);
    ok(Esys_Load(ctx,parent,pw,none,none,&blob.wrapped,&blob.pub,&h.id));
    return h;
  }
  Bytes exercise(ESYS_TR key,ESYS_TR session,View input,bool decrypt) {
    TPM2B_MAX_BUFFER in{};
    require(input.size()==16);
    in.size=16;
    std::copy(input.begin(),input.end(),in.buffer);
    TPM2B_IV iv{}; iv.size=16; // synthetic one-block known-answer exercise only
    Output<TPM2B_MAX_BUFFER> out; Output<TPM2B_IV> next;
    ok(Esys_EncryptDecrypt2(ctx,key,session,none,none,&in,decrypt?TPM2_YES:TPM2_NO,
                            TPM2_ALG_CFB,&iv,&out.value,&next.value));
    return {out->buffer,out->buffer+out->size};
  }
};
Plan transition(const Epoch& e,Team& team,const Key& owner) {
  Plan p(e,team.roster(owner),{1,2});
  for (Index i=1;i<=3;++i) for (auto side:{Side::source,Side::successor})
    p.accept(p.sign(side,i,team.key(i)));
  return p;
}
template<class Lab> void exercise_epochs(Lab& sim,std::uint64_t start_count) {
  require(start_count>0 && start_count<=std::numeric_limits<std::uint64_t>::max()-2);
  auto owner=Key::generate(),release=Key::generate();
  Team team(owner,4,1);
  Epoch start{team.roster(owner),0,1,{1}};
  auto first=transition(start,team,owner);
  auto second=transition(first.after,team,owner);
  Pin pin{name(sim.ctx,sim.parent),name(sim.ctx,sim.nv),read_pcr(sim.ctx).value,
          start.id(),0,start_count,release.export_public(),true};
  std::vector<Blob> staged;
  bool persist=true;
  auto store=[&](const Transition&,const Blob& b){
    if (!persist) return false;
    staged.push_back(b);
    return true;
  };
  Quote ak(sim.ctx,sim.ak,name(sim.ctx,sim.ak));
  auto verify=[&](const Pin& p,const Transition& t,View proof){ return ak.verify(p,t,proof); };
  auto wrong=pin; wrong.nv_name[0]^=1;
  rejects([&]{Backend bad(sim.ctx,sim.parent,sim.nv,wrong,sim.credential,verify,store);});
  Backend hw(sim.ctx,sim.parent,sim.nv,pin,sim.credential,verify,store);
  const auto initial_binding=hw.checked_boot_binding();
  require(initial_binding!=Digest{} && initial_binding==hw.checked_boot_binding());
  HardwareRatchet stale(first,Bytes{1});
  rejects([&]{stale.advance(hw,Bytes{2},Bytes{3});});
  auto advance=[&](const Plan& p,bool good) {
    HardwareRatchet attempt(p,Bytes{4});
    auto id=authorization(attempt.binding());
    auto sig=release.sign(id,approve_domain());
    if (!good) sig[0]^=1;
    auto current=pin;
    current.tip=p.before.id(); current.epoch=p.before.number;
    auto quote=ak.get(current,attempt.binding());
    auto tampered=quote; tampered.back()^=1;
    require(!ak.verify(current,attempt.binding(),tampered));
    return attempt.advance(hw,quote,sig);
  };
  rejects([&]{(void)advance(first,false);});
  persist=false;
  rejects([&]{(void)advance(first,true);});
  require(staged.empty());
  persist=true;
  auto h1=advance(first,true);
  const auto binding1=hw.checked_boot_binding();
  require(binding1!=initial_binding);
  require(staged.size()==1 && staged[0].handle==h1 && staged[0].counter==start_count+1);
  rejects([&]{(void)advance(first,true);});
  Bytes data(16,0x47);
  auto old=sim.load(staged[0]);
  auto cipher=sim.exercise(old.id,hw.authorize(staged[0]).id,data,false);
  require(cipher!=data && sim.exercise(old.id,hw.authorize(staged[0]).id,cipher,true)==data);
  rejects([&]{sim.exercise(old.id,pw,cipher,true);});
  auto cached=hw.authorize(staged[0]);
  ok(Esys_FlushContext(sim.ctx,old.id)); old.id=none;
  auto h2=advance(second,true);
  require(hw.checked_boot_binding()!=binding1);
  require(staged.size()==2 && h2!=h1 && h2==staged[1].handle && staged[1].counter==start_count+2);
  auto reloaded=sim.load(staged[0]);
  bool invalidated=false;
  try { (void)sim.exercise(reloaded.id,cached.id,cipher,true); }
  catch(const tpm::Error& e) { invalidated=e.code==TPM2_RC_PCR_CHANGED; }
  require(invalidated);
  ok(Esys_FlushContext(sim.ctx,reloaded.id)); reloaded.id=none;
  {
    auto replay=sim.load(staged[0]); // stale encrypted disk object is still loadable
    bool refused=false;
    try { (void)hw.authorize(staged[0]); }
    catch(const tpm::Error& e) { refused=e.code==TPM2_RC_POLICY; }
    require(refused);
  }
  rejects([&]{Backend rollback(sim.ctx,sim.parent,sim.nv,pin,sim.credential,verify,store);});
  auto current=sim.load(staged[1]);
  auto encrypted=sim.exercise(current.id,hw.authorize(staged[1]).id,data,false);
  require(sim.exercise(current.id,hw.authorize(staged[1]).id,encrypted,true)==data);
  sim.after_tests(hw,staged[1]);
}
}
