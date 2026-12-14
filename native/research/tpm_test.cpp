#include "tpm_drill.hpp"
#include <iostream>
#include <filesystem>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <unistd.h>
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
  }
  ~Scratch() {
    std::error_code ec;
    std::filesystem::current_path(old,ec);
    std::filesystem::remove_all(dir,ec);
  }
};
// Test provisioning has exactly one destination, an in-process volatile
// libtpms instance. There is no CLI, environment or physical device fallback.
struct Simulator:Rig {
  TSS2_TCTI_CONTEXT* t=nullptr;

  Simulator() {
    credential=challenge();
    ok(Tss2_TctiLdr_Initialize("libtpms",&t));
    ok(Esys_Initialize(&ctx,t,nullptr));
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
    Tss2_TctiLdr_Finalize(&t);
  }
  void after_tests(Backend& hw,const Blob& blob) {
    extend(ctx,ESYS_TR_PCR7,challenge());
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
