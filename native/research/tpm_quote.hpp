#pragma once
#include "tpm_ratchet.hpp"
#include <tss2/tss2_mu.h>

// Local, pinned AK evidence for the hardware bench. Trust in the TPM channel,
// AK provenance and the PCR baseline must be established independently.
namespace sealed::research::tpm {
class Quote {
  ESYS_CONTEXT* ctx;
  ESYS_TR ak;
  const Digest trusted;
  Digest binding(const Pin& pin,const Transition& t) const {
    Bytes b;
    append(b,label("sealed.tpm.quote.v1")); append(b,authorization(t));
    append(b,trusted); append(b,pin.parent_name); append(b,pin.nv_name);
    append(b,pin.pcr7); append(b,pin.tip); append(b,crypto::sha256(pin.release_key));
    codec::append_u64(b,pin.epoch); codec::append_u64(b,pin.nv_base);
    return crypto::sha256(b);
  }
 public:
  Quote(ESYS_CONTEXT* c,ESYS_TR key,const Digest& pinned):ctx(c),ak(key),trusted(pinned) {
    require(name(ctx,ak)==trusted);
    Output<TPM2B_PUBLIC> info;
    ok(Esys_ReadPublic(ctx,ak,none,none,none,&info.value,nullptr,nullptr));
    auto& pub=info->publicArea;
    constexpr auto flags=TPMA_OBJECT_FIXEDTPM|TPMA_OBJECT_FIXEDPARENT|TPMA_OBJECT_RESTRICTED|
                         TPMA_OBJECT_SIGN_ENCRYPT|TPMA_OBJECT_SENSITIVEDATAORIGIN;
    require(pub.type==TPM2_ALG_ECC && pub.parameters.eccDetail.curveID==TPM2_ECC_NIST_P256 &&
            (pub.objectAttributes&flags)==flags && !(pub.objectAttributes&TPMA_OBJECT_DECRYPT));
  }
  Bytes get(const Pin& p,const Transition& t) const {
    auto challenge=binding(p,t);
    TPM2B_DATA nonce{}; nonce.size=32;
    std::copy(challenge.begin(),challenge.end(),nonce.buffer);
    TPMT_SIG_SCHEME scheme{};
    scheme.scheme=TPM2_ALG_ECDSA;
    scheme.details.ecdsa.hashAlg=TPM2_ALG_SHA256;
    auto sel=selection();
    Output<TPM2B_ATTEST> evidence;
    Output<TPMT_SIGNATURE> signature;
    ok(Esys_Quote(ctx,ak,pw,none,none,&nonce,&scheme,&sel,&evidence.value,&signature.value));
    Bytes data(4096);
    size_t pos=0;
    ok(Tss2_MU_TPM2B_ATTEST_Marshal(evidence.value,data.data(),data.size(),&pos));
    ok(Tss2_MU_TPMT_SIGNATURE_Marshal(signature.value,data.data(),data.size(),&pos));
    data.resize(pos);
    return data;
  }
  bool verify(const Pin& p,const Transition& t,View proof) const {
    if (proof.size()>4096 || proof.empty() || name(ctx,ak)!=trusted) return false;
    TPM2B_ATTEST raw{};
    TPMT_SIGNATURE sig{};
    TPMS_ATTEST info{};
    size_t pos=0,off=0;
    if (Tss2_MU_TPM2B_ATTEST_Unmarshal(proof.data(),proof.size(),&pos,&raw) ||
        Tss2_MU_TPMT_SIGNATURE_Unmarshal(proof.data(),proof.size(),&pos,&sig) ||
        pos!=proof.size() || sig.sigAlg!=TPM2_ALG_ECDSA || sig.signature.ecdsa.hash!=TPM2_ALG_SHA256 ||
        Tss2_MU_TPMS_ATTEST_Unmarshal(raw.attestationData,raw.size,&off,&info) || off!=raw.size ||
        info.magic!=TPM2_GENERATED_VALUE || info.type!=TPM2_ST_ATTEST_QUOTE ||
        !crypto::ct_equal(View(info.extraData.buffer,info.extraData.size),binding(p,t))) return false;
    auto& q=info.attested.quote;
    auto& s=q.pcrSelect.pcrSelections[0];
    if (q.pcrSelect.count!=1 || s.hash!=TPM2_ALG_SHA256 || s.sizeofSelect!=3 ||
        s.pcrSelect[0]!=0x80 || s.pcrSelect[1] || s.pcrSelect[2] ||
        !crypto::ct_equal(View(q.pcrDigest.buffer,q.pcrDigest.size),crypto::sha256(p.pcr7))) return false;
    auto hash=crypto::sha256(View(raw.attestationData,raw.size));
    TPM2B_DIGEST digest{}; digest.size=32;
    std::copy(hash.begin(),hash.end(),digest.buffer);
    Output<TPMT_TK_VERIFIED> ticket;
    return Esys_VerifySignature(ctx,ak,none,none,none,&digest,&sig,&ticket.value)==TSS2_RC_SUCCESS;
  }
};
} // namespace sealed::research::tpm
