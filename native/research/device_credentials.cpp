// Isolated RFC 9881 / RFC 5280 feasibility experiment. No client entry point.
// The X.509 names, clock, EKU and CRL choices below are synthetic test policy.
#include "sealed/crypto.hpp"
#include "sealed/profile.hpp"
#include <iostream>
#include <string>
#include <openssl/x509v3.h>

namespace {
using sealed::profile::owned;
using namespace sealed::crypto;
constexpr time_t epoch=1800000000;
void need(bool accept,const char* why){ if(!accept) throw std::runtime_error(why); }
auto signing_key() {
    auto ctx=owned<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_from_name(nullptr,"ML-DSA-65",nullptr),"ML-DSA");
    need(EVP_PKEY_keygen_init(ctx.get())==1,"keygen init");
    EVP_PKEY* key{}; need(EVP_PKEY_generate(ctx.get(),&key)==1,"keygen"); return owned<EVP_PKEY_free>(key,"key");
}
auto id() {
    // Exactly 256 random bits; hex only for the synthetic X.509 name.
    auto bytes=random_secret(32);
    std::string out; constexpr char alphabet[]="0123456789abcdef";
    for(auto b:bytes.view()){ out.push_back(alphabet[b>>4]); out.push_back(alphabet[b&15]); }
    return out;
}
auto name(const std::string& id) {
    auto n=owned<X509_NAME_free>(X509_NAME_new(),"name");
    need(X509_NAME_add_entry_by_NID(n.get(),NID_commonName,MBSTRING_ASC,
          reinterpret_cast<const unsigned char*>(id.data()),static_cast<int>(id.size()),-1,0)==1,"name binding");
    return n;
}
auto date(time_t t) { return owned<ASN1_TIME_free>(ASN1_TIME_set(nullptr,t),"date"); }
void extension(X509* cert,X509* issuer,int nid,const char* text) {
    X509V3_CTX c{}; X509V3_set_ctx(&c,issuer,cert,nullptr,nullptr,0);
    auto x=owned<X509_EXTENSION_free>(X509V3_EXT_conf_nid(nullptr,&c,nid,text),"extension");
    need(X509_add_ext(cert,x.get(),-1)==1,"add extension");
}
auto issue(EVP_PKEY* key,const std::string& subject,long serial,X509* root,EVP_PKEY* signer) {
    auto c=owned<X509_free>(X509_new(),"certificate");
    auto subject_name=name(subject);
    need(X509_set_version(c.get(),2)==1 && ASN1_INTEGER_set(X509_get_serialNumber(c.get()),serial)==1 &&
        X509_set_subject_name(c.get(),subject_name.get())==1 &&
        X509_set_issuer_name(c.get(),root?X509_get_subject_name(root):subject_name.get())==1 &&
        X509_set_pubkey(c.get(),key)==1 && X509_set1_notBefore(c.get(),date(epoch-10).get())==1 &&
        X509_set1_notAfter(c.get(),date(epoch+3600).get())==1,"certificate fields");
    auto* issuer=root?root:c.get();
    extension(c.get(),issuer,NID_basic_constraints,root?"critical,CA:FALSE":"critical,CA:TRUE,pathlen:0");
    extension(c.get(),issuer,NID_key_usage,root?"critical,digitalSignature":"critical,keyCertSign,cRLSign");
    // Opaque test-only SKI; do not rely on the legacy SHA-1 "hash" shorthand.
    auto key_id=id();
    extension(c.get(),issuer,NID_subject_key_identifier,key_id.c_str());
    if(root){
        extension(c.get(),issuer,NID_authority_key_identifier,"keyid:always");
        extension(c.get(),issuer,NID_ext_key_usage,"clientAuth");
    }
    need(X509_sign(c.get(),signer,nullptr)>0,"RFC 9881 certificate signature");
    return c;
}
auto crl(X509* root,EVP_PKEY* signer,X509* revoke=nullptr) {
    auto c=owned<X509_CRL_free>(X509_CRL_new(),"CRL");
    need(X509_CRL_set_version(c.get(),1)==1 && X509_CRL_set_issuer_name(c.get(),X509_get_subject_name(root))==1 &&
        X509_CRL_set1_lastUpdate(c.get(),date(epoch-1).get())==1 &&
        X509_CRL_set1_nextUpdate(c.get(),date(epoch+60).get())==1,"CRL fields");
    if(revoke) {
        auto entry=owned<X509_REVOKED_free>(X509_REVOKED_new(),"revocation");
        need(X509_REVOKED_set_serialNumber(entry.get(),X509_get_serialNumber(revoke))==1 &&
             X509_REVOKED_set_revocationDate(entry.get(),date(epoch-1).get())==1 &&
             X509_CRL_add0_revoked(c.get(),entry.get())==1,"CRL entry"); entry.release();
    }
    need(X509_CRL_sort(c.get())==1 && X509_CRL_sign(c.get(),signer,nullptr)>0,"CRL signature"); return c;
}
bool verify(X509* leaf,X509* pinned,X509_CRL* list,const std::string& account,const std::string& device,
            time_t now=epoch,int purpose=X509_PURPOSE_SSL_CLIENT) {
    auto account_name=name(account), device_name=name(device);
    if(!list || X509_NAME_cmp(X509_get_subject_name(pinned),account_name.get())!=0 ||
       X509_NAME_cmp(X509_get_subject_name(leaf),device_name.get())!=0 || X509_check_ca(leaf)!=0) return false;
    for(auto* c:{pinned,leaf}) {
        if(!EVP_PKEY_is_a(X509_get0_pubkey(c),"ML-DSA-65") || X509_get_signature_nid(c)!=NID_ML_DSA_65) return false;
    }
    if(X509_CRL_get_signature_nid(list)!=NID_ML_DSA_65) return false;
    auto store=owned<X509_STORE_free>(X509_STORE_new(),"empty store"); // no OS roots or online lookup
    need(X509_STORE_add_cert(store.get(),pinned)==1 && X509_STORE_add_crl(store.get(),list)==1,"fixture trust");
    auto ctx=owned<X509_STORE_CTX_free>(X509_STORE_CTX_new(),"validation");
    need(X509_STORE_CTX_init(ctx.get(),store.get(),leaf,nullptr)==1 &&
         X509_STORE_CTX_set_purpose(ctx.get(),purpose)==1,"verification setup");
    auto* params=X509_STORE_CTX_get0_param(ctx.get());
    X509_VERIFY_PARAM_set_time(params,now);
    need(X509_VERIFY_PARAM_set_flags(params,X509_V_FLAG_CRL_CHECK|X509_V_FLAG_CHECK_SS_SIGNATURE|X509_V_FLAG_X509_STRICT)==1,
         "strict verification");
    X509_VERIFY_PARAM_set_depth(params,0); // directly issued only
    return X509_verify_cert(ctx.get())==1;
}
auto der_roundtrip(X509* c,bool corrupt=false) {
    const int size=i2d_X509(c,nullptr);
    need(size>0 && size<=16384,"fixture DER size");
    Bytes der(size); auto* out=der.data();
    need(i2d_X509(c,&out)==size,"DER encode");
    if(corrupt) der.back()^=1;
    const Byte* in=der.data();
    auto parsed=owned<X509_free>(d2i_X509(nullptr,&in,size),"DER parse");
    need(in==der.data()+size,"DER suffix"); return parsed;
}
void run() {
    const auto account=id(), device=id(); need(account!=device,"distinct identifiers");
    auto rk=signing_key(), dk=signing_key(), next_key=signing_key(), impostor=signing_key();
    auto root=issue(rk.get(),account,1,nullptr,rk.get());
    auto leaf=issue(dk.get(),device,2,root.get(),rk.get());
    auto next=issue(next_key.get(),device,3,root.get(),rk.get());
    auto fake=issue(impostor.get(),account,1,nullptr,impostor.get());
    auto good=crl(root.get(),rk.get()), revoked=crl(root.get(),rk.get(),leaf.get()), wrong=crl(root.get(),impostor.get());
    auto received=der_roundtrip(leaf.get()), damaged=der_roundtrip(leaf.get(),true);
    need(verify(received.get(),root.get(),good.get(),account,device),"pinned link rejected");
    need(!verify(damaged.get(),root.get(),good.get(),account,device),"modified certificate");
    need(!verify(root.get(),root.get(),good.get(),account,account),"root as device");
    need(!verify(leaf.get(),fake.get(),good.get(),account,device),"root substitution");
    need(!verify(leaf.get(),root.get(),wrong.get(),account,device),"bad CRL signature");
    need(!verify(leaf.get(),root.get(),nullptr,account,device),"missing revocation information");
    need(!verify(leaf.get(),root.get(),good.get(),account,device,epoch+61),"expired CRL");
    need(!verify(leaf.get(),root.get(),good.get(),account,device,epoch-600),"not-yet-valid");
    need(!verify(leaf.get(),root.get(),good.get(),device,device),"account mismatch");
    need(!verify(leaf.get(),root.get(),good.get(),account,account),"device mismatch");
    need(!verify(leaf.get(),root.get(),good.get(),account,device,epoch,X509_PURPOSE_SSL_SERVER),"wrong role");
    need(!verify(leaf.get(),root.get(),revoked.get(),account,device) &&
          verify(next.get(),root.get(),revoked.get(),account,device),"revoke old / verify new");
    // A prior, still-valid signed CRL by itself cannot establish latest state.
    need(verify(leaf.get(),root.get(),good.get(),account,device),"stale-view scenario");
}
}
int main(){ try {run();} catch(const std::exception& e){std::cerr<<e.what()<<'\n'; return 1;} }
