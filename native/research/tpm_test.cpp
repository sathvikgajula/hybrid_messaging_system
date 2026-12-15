#include "tpm_drill.hpp"
#include "boot_freshness.hpp"
#include <iostream>
#include <filesystem>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <type_traits>
#include <libtpms/tpm_library.h>
#include <libtpms/tpm_memory.h>
using namespace sealed::research::tpm;

namespace {
// Some libtpms releases create NVChip in the working directory even when
// the TCTI has no state path. Isolate every run on a private tmpfs directory.
struct Scratch {
  std::filesystem::path old=std::filesystem::current_path(),dir;
  Scratch() {
    struct statfs fs{};
    require(!statfs("/dev/shm",&fs) && fs.f_type==TMPFS_MAGIC);
    char path[]="/dev/shm/sealed-tpm-XXXXXX";
    require(mkdtemp(path)!=nullptr);
    dir=path;
    std::filesystem::current_path(dir);
    require(!setenv("TPM_PATH",dir.c_str(),1));
  }
  ~Scratch() {
    std::error_code ec;
    std::filesystem::current_path(old,ec);
    std::filesystem::remove_all(dir,ec);
  }
};
// The 4.0.1 libtpms plugin returns an empty SHA-256 PCR selection with
// some emulator builds. Pass ESAPI commands straight to libtpms instead.
// This test transport neither interprets TPM commands nor fabricates replies.
struct LocalTpm {
  TSS2_TCTI_CONTEXT_COMMON_V1 api{};
  unsigned char* reply=nullptr;
  uint32_t length=0,capacity=0;
  bool pending=false;
  TSS2_TCTI_CONTEXT* get() { return reinterpret_cast<TSS2_TCTI_CONTEXT*>(&api); }
  LocalTpm() {
    api.magic=0x5345414c54504d31ULL;
    api.version=1;
    api.transmit=[](TSS2_TCTI_CONTEXT* c,size_t n,const uint8_t* data)->TSS2_RC {
      auto& self=*reinterpret_cast<LocalTpm*>(c);
      if (self.pending) return TSS2_TCTI_RC_BAD_SEQUENCE;
      std::array<uint8_t,8192> command{};
      if (!data || n<10 || n>command.size()) return TSS2_TCTI_RC_BAD_VALUE;
      std::copy_n(data,n,command.begin());
      auto rc=TPMLIB_Process(&self.reply,&self.length,&self.capacity,command.data(),
                             static_cast<uint32_t>(n));
      OPENSSL_cleanse(command.data(),n);
      if (rc || !self.reply || self.length<10 || self.length>self.capacity)
        return TSS2_TCTI_RC_IO_ERROR;
      self.pending=true;
      return TSS2_RC_SUCCESS;
    };
    api.receive=[](TSS2_TCTI_CONTEXT* c,size_t* size,uint8_t* data,int32_t)->TSS2_RC {
      auto& self=*reinterpret_cast<LocalTpm*>(c);
      if (!self.pending) return TSS2_TCTI_RC_BAD_SEQUENCE;
      if (!size) return TSS2_TCTI_RC_BAD_REFERENCE;
      auto n=self.length;
      if (!data) { *size=n; return TSS2_RC_SUCCESS; }
      if (*size<n) { *size=n; return TSS2_TCTI_RC_INSUFFICIENT_BUFFER; }
      *size=n;
      std::copy_n(self.reply,n,data);
      OPENSSL_cleanse(self.reply,n);
      self.pending=false;
      return TSS2_RC_SUCCESS;
    };
    require(TPMLIB_ChooseTPMVersion(TPMLIB_TPM_VERSION_2)==0 && TPMLIB_MainInit()==0);
  }
  LocalTpm(const LocalTpm&)=delete;
  ~LocalTpm() {
    if (reply) TPM_Free(reply);
    TPMLIB_Terminate();
  }
};
static_assert(std::is_standard_layout_v<LocalTpm>);

// Test provisioning has exactly one destination, an in-process volatile
// libtpms instance. There is no CLI, environment or physical device fallback.
struct Simulator:Rig {
  LocalTpm local;

  Simulator() {
    credential=challenge();
    ok(Esys_Initialize(&ctx,local.get(),nullptr));
    ok(Esys_Startup(ctx,TPM2_SU_CLEAR));
    TPM2B_PUBLIC pub{};
    auto& p=pub.publicArea;
    p.nameAlg=TPM2_ALG_SHA256;
    p.type=TPM2_ALG_RSA;
    p.objectAttributes=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_RESTRICTED|
                       TPMA_OBJECT_USERWITHAUTH|TPMA_OBJECT_DECRYPT|TPMA_OBJECT_SENSITIVEDATAORIGIN;
    auto& rsa=p.parameters.rsaDetail;
    rsa.symmetric.algorithm=TPM2_ALG_AES; rsa.symmetric.keyBits.aes=128;
    rsa.symmetric.mode.aes=TPM2_ALG_CFB; rsa.scheme.scheme=TPM2_ALG_NULL; rsa.keyBits=2048;
    TPM2B_SENSITIVE_CREATE secret{};
    TPM2B_DATA outside{}; TPML_PCR_SELECTION selection{};
    ok(Esys_CreatePrimary(ctx,ESYS_TR_RH_OWNER,pw,none,none,&secret,&pub,&outside,
                          &selection,&parent,nullptr,nullptr,nullptr,nullptr));
    pub={};
    p.nameAlg=TPM2_ALG_SHA256;
    p.type=TPM2_ALG_ECC;
    p.objectAttributes=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_RESTRICTED|
                       TPMA_OBJECT_USERWITHAUTH|TPMA_OBJECT_SIGN_ENCRYPT|TPMA_OBJECT_SENSITIVEDATAORIGIN;
    auto& ecc=p.parameters.eccDetail;
    ecc.symmetric.algorithm=TPM2_ALG_NULL;
    ecc.scheme.scheme=TPM2_ALG_ECDSA;
    ecc.scheme.details.ecdsa.hashAlg=TPM2_ALG_SHA256;
    ecc.kdf.scheme=TPM2_ALG_NULL;
    ecc.curveID=TPM2_ECC_NIST_P256;
    ok(Esys_CreatePrimary(ctx,ESYS_TR_RH_OWNER,pw,none,none,&secret,&pub,&outside,
                          &selection,&ak,nullptr,nullptr,nullptr,nullptr));
    TPM2B_NV_PUBLIC index{};
    index.nvPublic.nvIndex=0x01500023;
    index.nvPublic.attributes=attributes;
    index.nvPublic.nameAlg=TPM2_ALG_SHA256;
    index.nvPublic.dataSize=8;
    TPM2B_AUTH auth{}; auth.size=32;
    std::copy(credential.begin(),credential.end(),auth.buffer);
    ok(Esys_NV_DefineSpace(ctx,ESYS_TR_RH_OWNER,pw,none,none,&auth,&index,&nv));
    ok(Esys_TR_SetAuth(ctx,nv,&auth));
    ok(Esys_NV_Increment(ctx,nv,nv,pw,none,none));
    extend(ctx,ESYS_TR_PCR7,challenge());
  }
  ~Simulator() {
    if (ctx) {
      if (ak!=none) (void)Esys_FlushContext(ctx,ak);
      (void)Esys_FlushContext(ctx,parent);
      Esys_Finalize(&ctx);
    }
  }
  void after_tests(Backend& hw,const Blob& blob) {
    // Same ESAPI backend as the lab drill. Use two synthetic witness keys.
    // This fixture's SCAH1 is generation 1 while the TPM has advanced twice.
    auto op=Key::generate();
    auto emergency=sealed::crypto::RecoverySigningKey::generate();
    Team witnesses(op,2,4);
    auto roster=witnesses.roster(op);
    const auto requester=sealed::direct::derive_device_id(op.export_public());
    const auto deployment=sealed::crypto::sha256(label("sim deployment"));
    const auto kat=sealed::crypto::sha256(label("sim KAT"));
    const auto code=sealed::crypto::sha256(label("sim code"));
    sealed::agility::AgilityMigrationEngine engine("sim-head",op.export_public(),
        emergency.export_public(),1,{kat},{code});
    sealed::agility::AgilityManifest m{};
    m.manifest_generation=1;
    m.suite_id=0x1001;
    m.activation_epoch=1;
    m.sunset_epoch=100;
    m.min_client_version=1;
    m.permitted_combinations={5};
    m.kat_vector_digest=kat;
    m.parameter_id="sim";
    m.approved_code_hash=code;
    sealed::agility::sign_manifest_operational(m,op);
    engine.stage_manifest(m.encode());
    engine.activate_staged(1,0);
    const boot::Checkpoint pin{deployment,requester,hw.checked_boot_binding(),1,
                               m.digest(),engine.persisted_record_digest()};
    auto collect=[&](boot::BootCheck& check) {
      mesh_reliable::DeliveredControl query{};
      query.payload=check.request();
      for (Index i=1;i<=2;++i) {
        mesh_reliable::DeliveredControl reply{};
        reply.payload=boot::answer(pin,requester,roster,i,witnesses.key(i),query);
        check.observe(reply,2);
      }
      require(check.quorum());
    };
    boot::BootCheck ok_boot(deployment,requester,roster,engine,hw,1);
    collect(ok_boot);
    ok_boot.finish(engine,hw,3);
    boot::BootCheck stale(deployment,requester,roster,engine,hw,1);
    collect(stale);
    extend(ctx,ESYS_TR_PCR7,challenge());
    rejects([&]{stale.finish(engine,hw,3);});
    rejects([&]{hw.checked_boot_binding();});
    rejects([&]{hw.authorize(blob);});
  }
};
}
int main() try {
  Scratch scratch;
  Simulator sim;
  exercise_epochs(sim,1);
  std::cout<<"ESAPI libtpms counter, PCR, replay, cached session and rotation checks passed\n";
} catch(const tpm::Error& e) {
  std::cerr<<"TPM error 0x"<<std::hex<<e.code<<"\n"; return 1;
} catch(const std::exception& e) {
  std::cerr<<e.what()<<'\n'; return 1;
}
