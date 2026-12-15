#pragma once
#include "epoch_security.hpp"
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>
#include <mutex>

// Linux TPM 2.0 research backend. No provisioning, clearing, reset or NV
// deletion in this adapter. Use a dedicated lab TPM, exclusively owned NV
// counter, reserved PCR 15 and an externally verified release service.
namespace sealed::research::tpm {
using namespace grid;
constexpr ESYS_TR none=ESYS_TR_NONE,pw=ESYS_TR_PASSWORD;
constexpr TPMA_NV attributes=TPMA_NV_AUTHREAD|TPMA_NV_AUTHWRITE|TPMA_NV_NO_DA|
                              (TPM2_NT_COUNTER<<TPMA_NV_TPM2_NT_SHIFT);
struct Error:std::runtime_error {
  TSS2_RC code;
  explicit Error(TSS2_RC rc):std::runtime_error("TPM command failed"),code(rc) {}
};
inline void ok(TSS2_RC rc) { if (rc!=TSS2_RC_SUCCESS) throw Error(rc); }
template<class T> struct Output {
  T* value=nullptr;
  Output()=default;
  Output(const Output&)=delete;
  ~Output(){ Esys_Free(value); }
  T* operator->() const { require(value); return value; }
};
class Device {
  TSS2_TCTI_CONTEXT* transport=nullptr;
  ESYS_CONTEXT* context=nullptr;
 public:
  Device() {
    ok(Tss2_TctiLdr_Initialize("device:/dev/tpmrm0",&transport));
    auto rc=Esys_Initialize(&context,transport,nullptr);
    if (rc) { Tss2_TctiLdr_Finalize(&transport); throw Error(rc); }
  }
  Device(const Device&)=delete;
  ~Device(){ Esys_Finalize(&context); Tss2_TctiLdr_Finalize(&transport); }
  ESYS_CONTEXT* get() const { return context; }
  ESYS_TR existing(TPM2_HANDLE raw) {
    ESYS_TR handle=none;
    ok(Esys_TR_FromTPMPublic(context,raw,none,none,none,&handle));
    return handle;
  }
};
struct HandleGuard {
  ESYS_CONTEXT* ctx;
  ESYS_TR id=none;
  explicit HandleGuard(ESYS_CONTEXT* c):ctx(c) {}
  HandleGuard(const HandleGuard&)=delete;
  HandleGuard(HandleGuard&& h) noexcept:ctx(h.ctx),id(std::exchange(h.id,none)) {}
  ~HandleGuard(){ if (id!=none) (void)Esys_FlushContext(ctx,id); }
};
inline Digest name(ESYS_CONTEXT* ctx,ESYS_TR handle) {
  Output<TPM2B_NAME> out;
  ok(Esys_TR_GetName(ctx,handle,&out.value));
  require(out->size==34 && out->name[0]==0 && out->name[1]==TPM2_ALG_SHA256);
  return crypto::sha256(View(out->name,out->size));
}
inline TPML_PCR_SELECTION selection() {
  TPML_PCR_SELECTION p{};
  p.count=1; p.pcrSelections[0].hash=TPM2_ALG_SHA256;
  p.pcrSelections[0].sizeofSelect=3; p.pcrSelections[0].pcrSelect[0]=0x80;
  return p;
}
struct Measured { Digest value; UINT32 updates; };
inline Measured read_pcr(ESYS_CONTEXT* ctx) {
  auto sel=selection();
  Output<TPML_PCR_SELECTION> selected;
  Output<TPML_DIGEST> digest;
  UINT32 updates=0;
  ok(Esys_PCR_Read(ctx,none,none,none,&sel,&updates,&selected.value,&digest.value));
  require(selected->count==1 && selected->pcrSelections[0].hash==TPM2_ALG_SHA256 &&
          selected->pcrSelections[0].pcrSelect[0]==0x80 &&
          digest->count==1 && digest->digests[0].size==32);
  Digest data{};
  std::copy_n(digest->digests[0].buffer,32,data.begin());
  return {data,updates};
}
inline void extend(ESYS_CONTEXT* ctx,ESYS_TR pcr,const Digest& data) {
  TPML_DIGEST_VALUES v{};
  v.count=1; v.digests[0].hashAlg=TPM2_ALG_SHA256;
  std::copy(data.begin(),data.end(),v.digests[0].digest.sha256);
  ok(Esys_PCR_Extend(ctx,pcr,pw,none,none,&v));
}
struct Pin {
  Digest parent_name,nv_name,pcr7,tip;
  std::uint64_t epoch,nv_base;
  Bytes release_key;
  bool dedicated_pcr15=false;
};
struct Blob {
  TPM2B_PUBLIC pub{};
  TPM2B_PRIVATE wrapped{};
  Digest epoch_id{};
  std::uint64_t counter=0;
  Handle handle{};
};
// Callback must validate a fresh external attestation against the pinned
// platform and authorization(t). The staging sink stores only the encrypted
// child and public metadata on an authenticated external store before commit.
using VerifyQuote=std::function<bool(const Pin&,const Transition&,View)>;
using Stage=std::function<bool(const Transition&,const Blob&)>;
inline auto approve_domain() { return label("sealed.tpm.advance.v1"); }
class Backend final:public RatchetHardware {
  ESYS_CONTEXT* ctx;
  ESYS_TR parent,nv;
  Pin pin;
  VerifyQuote verify;
  Stage stage;
  std::optional<Digest> admitted;
  bool uncertain=false;
  std::mutex mutex;
  std::uint64_t count(std::uint64_t epoch) const {
    require(epoch<=std::numeric_limits<std::uint64_t>::max()-pin.nv_base);
    return epoch+pin.nv_base;
  }
  HandleGuard session(TPM2_SE kind) const {
    HandleGuard s(ctx);
    TPMT_SYM_DEF symmetric{};
    symmetric.algorithm=TPM2_ALG_AES;
    symmetric.keyBits.aes=128;
    symmetric.mode.aes=TPM2_ALG_CFB;
    ok(Esys_StartAuthSession(ctx,parent,none,none,none,none,nullptr,kind,
                             &symmetric,TPM2_ALG_SHA256,&s.id));
    return s;
  }
  std::uint64_t current() const {
    auto h=session(TPM2_SE_HMAC);
    Output<TPM2B_MAX_NV_BUFFER> raw;
    ok(Esys_NV_Read(ctx,nv,nv,h.id,none,none,8,0,&raw.value));
    require(raw->size==8);
    Index off=0;
    return codec::read_u64(View(raw->buffer,8),off);
  }
  void check_tip() const {
    require(!uncertain && current()==count(pin.epoch) && read_pcr(ctx).value==pin.pcr7);
  }
  HandleGuard policy(std::uint64_t counter,bool trial) const {
    auto s=session(trial?TPM2_SE_TRIAL:TPM2_SE_POLICY);
    auto sel=selection();
    TPM2B_DIGEST digest{}; digest.size=32;
    auto expected=crypto::sha256(pin.pcr7);
    std::copy(expected.begin(),expected.end(),digest.buffer);
    // PCR first. A session that has passed PolicyNV must already be bound to
    // the PCR update counter. The advance barrier invalidates cached sessions.
    ok(Esys_PolicyPCR(ctx,s.id,none,none,none,&digest,&sel));
    TPM2B_OPERAND operand{}; operand.size=8;
    for (Index i=0;i<8;++i) operand.buffer[7-i]=static_cast<Byte>(counter>>(8*i));
    auto h=session(TPM2_SE_HMAC);
    ok(Esys_PolicyNV(ctx,nv,nv,s.id,h.id,none,none,&operand,0,TPM2_EO_EQ));
    ok(Esys_PolicyCommandCode(ctx,s.id,none,none,none,TPM2_CC_EncryptDecrypt2));
    return s;
  }
  Blob create(const Digest& id,std::uint64_t counter) const {
    auto trial=policy(counter,true);
    Output<TPM2B_DIGEST> digest;
    ok(Esys_PolicyGetDigest(ctx,trial.id,none,none,none,&digest.value));
    TPM2B_PUBLIC pub{};
    auto& p=pub.publicArea;
    p.type=TPM2_ALG_SYMCIPHER; p.nameAlg=TPM2_ALG_SHA256;
    // No USERWITHAUTH, no export, no duplication, no Unseal path. Generate
    // the AES key within the TPM. Even the authorized OS receives only a handle.
    p.objectAttributes=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_SENSITIVEDATAORIGIN|
                       TPMA_OBJECT_DECRYPT|TPMA_OBJECT_SIGN_ENCRYPT|TPMA_OBJECT_NODA;
    p.authPolicy=*digest.value;
    auto& sym=p.parameters.symDetail.sym;
    sym.algorithm=TPM2_ALG_AES; sym.keyBits.aes=256; sym.mode.aes=TPM2_ALG_CFB;
    TPM2B_SENSITIVE_CREATE secret{};
    TPM2B_DATA info{}; TPML_PCR_SELECTION creation{};
    Output<TPM2B_PUBLIC> exposed;
    Output<TPM2B_PRIVATE> wrapped;
    auto h=session(TPM2_SE_HMAC);
    ok(Esys_Create(ctx,parent,h.id,none,none,&secret,&pub,&info,&creation,
                   &wrapped.value,&exposed.value,nullptr,nullptr,nullptr));
    require(wrapped->size>0 && exposed->publicArea.authPolicy.size==32);
    Bytes binding;
    append(binding,id); codec::append_u64(binding,counter);
    append(binding,View(wrapped->buffer,wrapped->size));
    return {*exposed.value,*wrapped.value,id,counter,crypto::sha256(binding)};
  }
 public:
  Backend(ESYS_CONTEXT* context,ESYS_TR storage,ESYS_TR index,const Pin& trusted,
          View nv_auth,VerifyQuote attest,Stage persist)
    :ctx(context),parent(storage),nv(index),pin(trusted),verify(std::move(attest)),stage(std::move(persist)) {
    require(ctx && verify && stage && pin.dedicated_pcr15 && pin.tip!=Digest{} &&
            pin.release_key.size()==direct::kMlDsaPkBytes && nv_auth.size()==32 &&
            name(ctx,parent)==pin.parent_name && name(ctx,nv)==pin.nv_name);
    Output<TPM2B_NV_PUBLIC> n;
    ok(Esys_NV_ReadPublic(ctx,nv,none,none,none,&n.value,nullptr));
    require(n->nvPublic.dataSize==8 && n->nvPublic.nameAlg==TPM2_ALG_SHA256 &&
            n->nvPublic.attributes==(attributes|TPMA_NV_WRITTEN));
    TPM2B_AUTH auth{}; auth.size=32;
    std::copy(nv_auth.begin(),nv_auth.end(),auth.buffer);
    auto rc=Esys_TR_SetAuth(ctx,nv,&auth);
    OPENSSL_cleanse(&auth,sizeof(auth));
    ok(rc);
    check_tip();
  }
  // Local check only. The independently enrolled witness pins this binding.
  // The NV epoch and the software manifest generation advance independently.
  Digest checked_boot_binding() {
    std::lock_guard guard(mutex);
    check_tip();
    Bytes b{'S','N','V','B','1'};
    append(b,pin.parent_name);
    append(b,pin.nv_name);
    append(b,pin.pcr7);
    append(b,pin.tip);
    append(b,crypto::sha256(pin.release_key));
    codec::append_u64(b,pin.nv_base);
    codec::append_u64(b,pin.epoch);
    codec::append_u64(b,count(pin.epoch));
    return crypto::sha256(b);
  }
  bool attest_tip(const Transition& t,std::uint64_t counter,View quote) override {
    std::lock_guard guard(mutex);
    admitted.reset();
    check_tip();
    if (counter!=pin.epoch || t.previous!=pin.tip || quote.empty() || !verify(pin,t,quote)) return false;
    admitted=authorization(t);
    return true;
  }
  RatchetResult advance(const Transition& t,std::uint64_t counter,View certificate) override {
    std::lock_guard guard(mutex);
    auto bound=authorization(t);
    auto valid=std::exchange(admitted,std::nullopt);
    require(valid && *valid==bound && counter==pin.epoch && pin.tip==t.previous &&
            counter<std::numeric_limits<std::uint64_t>::max() &&
            crypto::VerificationKey::import_raw(pin.release_key).verify(bound,approve_domain(),certificate));
    check_tip();
    auto child=create(t.next,count(counter+1));
    require(stage(t,child));
    check_tip();
    auto old=read_pcr(ctx);
    require(old.updates && old.value==pin.pcr7);
    auto h=session(TPM2_SE_HMAC);
    // The TPM has no transaction spanning these two commands. On any ambiguous
    // result quarantine the adapter. Never retry the increment automatically.
    uncertain=true;
    ok(Esys_NV_Increment(ctx,nv,nv,h.id,none,none));
    extend(ctx,ESYS_TR_PCR15,bound);
    auto after=read_pcr(ctx);
    require(after.updates>old.updates && after.value==pin.pcr7 && current()==child.counter);
    pin.epoch=counter+1; pin.tip=t.next;
    uncertain=false;
    return {bound,pin.epoch,child.handle};
  }
  // A caller must pin the committed opaque handle separately. Use this only
  // for a hardware known-answer test, never as an application encryption mode.
  // The application still requires authenticated encryption and a trusted TEE.
  HandleGuard authorize(const Blob& b) const { return policy(b.counter,false); }
};
} // namespace sealed::research::tpm
