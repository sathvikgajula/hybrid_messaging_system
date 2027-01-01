// Isolated research executable, linked directly to the test SoftHSM module.
// The first 32 bytes identify a persistent object. No PKCS#11 session handle
// or key crosses process boundaries. Never install in an application bundle.
#include <pkcs11.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string_view>

namespace {
using Id = std::array<CK_BYTE,32>;
constexpr size_t limit=1024*1024;
void require(bool ok) { if(!ok) std::exit(2); }
void check(CK_RV status) {
  if(status!=CKR_OK) { std::fprintf(stderr,"PKCS11 result %lu\n",status); std::exit(3); }
}
void read_exact(Id& b) { require(std::fread(b.data(),1,b.size(),stdin)==b.size()); }
void done() { require(std::fgetc(stdin)==EOF && !std::ferror(stdin)); }
void emit(const unsigned char* p,size_t size) { require(std::fwrite(p,1,size,stdout)==size); }
struct Wipe {
  unsigned char* data;
  size_t n;
  ~Wipe() { volatile unsigned char* p=data;for(size_t i=0;i<n;i++) p[i]=0; }
};
int run(CK_SESSION_HANDLE session,std::string_view op) {
  if(op=="empty"){
    done();
    CK_OBJECT_CLASS kind=CKO_SECRET_KEY;
    CK_ATTRIBUTE secret{CKA_CLASS,&kind,sizeof kind};
    check(C_FindObjectsInit(session,&secret,1));
    CK_OBJECT_HANDLE found{};
    CK_ULONG count=0;
    check(C_FindObjects(session,&found,1,&count));
    check(C_FindObjectsFinal(session));
    require(count==0);
    return 0;
  }
  Id id{};
  read_exact(id);
  CK_OBJECT_CLASS kind=CKO_SECRET_KEY;
  CK_KEY_TYPE type=CKK_AES;
  CK_ULONG len=32;
  CK_BBOOL yes=CK_TRUE,no=CK_FALSE;
  CK_ATTRIBUTE params[]={
    {CKA_ID,id.data(),id.size()},{CKA_CLASS,&kind,sizeof kind},{CKA_KEY_TYPE,&type,sizeof type},
    {CKA_TOKEN,&yes,sizeof yes},{CKA_PRIVATE,&yes,sizeof yes},
    {CKA_EXTRACTABLE,&no,sizeof no},{CKA_SENSITIVE,&yes,sizeof yes},
    {CKA_ENCRYPT,&yes,sizeof yes},{CKA_DECRYPT,&yes,sizeof yes},
    {CKA_VALUE_LEN,&len,sizeof len},{CKA_COPYABLE,&no,sizeof no}
  };
  auto find=[&](){
    CK_OBJECT_HANDLE keys[2]{};
    CK_ULONG count=0;
    check(C_FindObjectsInit(session,params,3));
    check(C_FindObjects(session,keys,2,&count));
    check(C_FindObjectsFinal(session));
    require(count<=1);
    return count?keys[0]:CK_INVALID_HANDLE;
  };
  CK_OBJECT_HANDLE key=find();
  if(op=="create") {
    done();
    require(key==CK_INVALID_HANDLE);
    CK_MECHANISM gen{CKM_AES_KEY_GEN,nullptr,0};
    check(C_GenerateKey(session,&gen,params,std::size(params),&key));
    require(find()==key);
  }
  // The test journal can lose power immediately after an acknowledged
  // deletion. Only this explicit idempotent operation accepts absence.
  if(op=="retire-if-present" && key==CK_INVALID_HANDLE){
    done();require(find()==CK_INVALID_HANDLE);return 0;
  }
  require(key!=CK_INVALID_HANDLE);
  CK_BBOOL extractable=1,sensitive=0,copyable=1,never=0;
  CK_ATTRIBUTE policy[]={{CKA_EXTRACTABLE,&extractable,1},{CKA_SENSITIVE,&sensitive,1},
                         {CKA_COPYABLE,&copyable,1},{CKA_NEVER_EXTRACTABLE,&never,1}};
  check(C_GetAttributeValue(session,key,policy,std::size(policy)));
  require(!extractable && sensitive && !copyable && never);
  if(op=="create")return 0;
  if(op=="retire" || op=="retire-if-present"){
    done();check(C_DestroyObject(session,key));require(find()==CK_INVALID_HANDLE);return 0;
  }
  const bool mint=op=="mint";
  const bool seal=op=="seal" || mint;
  require(seal || op=="open");
  Id aad{};read_exact(aad);
  std::array<CK_BYTE,12> iv{};
  if(seal)check(C_GenerateRandom(session,iv.data(),iv.size()));
  else require(std::fread(iv.data(),1,iv.size(),stdin)==iv.size());
  auto input=std::make_unique<CK_BYTE[]>(limit+1);
  auto output=std::make_unique<CK_BYTE[]>(limit+16);
  Wipe a{input.get(),limit+1},b{output.get(),limit+16};
  size_t n=0;
  if(mint) {
    done();
    n=32;
    check(C_GenerateRandom(session,input.get(),n));
  } else {
    n=std::fread(input.get(),1,limit+1,stdin);
    require(n<=limit && std::feof(stdin) && !std::ferror(stdin));
  }
  if((seal && (!n || n>limit-28)) || (!seal && (n<=16 || n>limit-12)))return 4;
  CK_GCM_PARAMS gcm{iv.data(),iv.size(),96,aad.data(),aad.size(),128};
  CK_MECHANISM mechanism{CKM_AES_GCM,&gcm,sizeof gcm};
  CK_ULONG size=limit+16;
  if(seal){
    check(C_EncryptInit(session,&mechanism,key));
    check(C_Encrypt(session,input.get(),n,output.get(),&size));
    require(size==n+16);emit(iv.data(),iv.size());
  } else {
    check(C_DecryptInit(session,&mechanism,key));
    auto rc=C_Decrypt(session,input.get(),n,output.get(),&size);
    if(rc!=CKR_OK)return 4;
    require(size+16==n);
  }
  emit(output.get(),size);require(!std::fflush(stdout));return 0;
}
}
int main(int argc,char** argv){
  const char* test=std::getenv("SEALED_TEST_TOKEN");
  auto* pin=std::getenv("FIXTURE_PIN");
  require(argc==2 && test && std::string_view(test)=="isolated" && pin && std::strlen(pin)==24);
  check(C_Initialize(nullptr));
  std::array<CK_SLOT_ID,8> slots{};
  CK_ULONG n=slots.size();
  check(C_GetSlotList(CK_TRUE,slots.data(),&n));
  CK_SLOT_ID selected{};
  unsigned matches=0;
  for(size_t i=0;i<n;i++){
    CK_TOKEN_INFO info{};check(C_GetTokenInfo(slots[i],&info));
    auto label=std::string_view(reinterpret_cast<const char*>(info.label),sizeof info.label);
    if(label.substr(0,label.find_last_not_of(' ')+1)=="sealedTrial" && (info.flags & CKF_TOKEN_INITIALIZED)){
      matches++;selected=slots[i];
    }
  }
  require(matches==1);
  CK_SESSION_HANDLE session{};
  check(C_OpenSession(selected,CKF_SERIAL_SESSION|CKF_RW_SESSION,nullptr,nullptr,&session));
  check(C_Login(session,CKU_USER,reinterpret_cast<CK_BYTE_PTR>(pin),std::strlen(pin)));
  const auto result=run(session,argv[1]);
  check(C_Logout(session));check(C_CloseSession(session));check(C_Finalize(nullptr));
  return result;
}
