#include "tpm_drill.hpp"
#include <charconv>
#include <iostream>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

// Separate from CTest. Never defines, clears or resets an NV index, never
// extends a boot PCR. Both deliberate advances extend a reserved PCR 15.
namespace {
struct Physical:Rig {
  void after_tests(Backend&,const Blob&) {}
};
std::uint64_t number(std::string_view text,int radix) {
  std::uint64_t value=0;
  auto [p,ec]=std::from_chars(text.data(),text.data()+text.size(),value,radix);
  require(ec==std::errc{} && p==text.data()+text.size());
  return value;
}
TPM2_HANDLE index(std::string_view s,unsigned prefix) {
  auto h=number(s,16);
  require((h>>24)==prefix);
  return static_cast<TPM2_HANDLE>(h);
}
Digest identity(Physical& rig) {
  Bytes b;
  append(b,label("sealed.tpm.bench.v1"));
  for (auto handle:{rig.parent,rig.nv,rig.ak}) append(b,name(rig.ctx,handle));
  append(b,read_pcr(rig.ctx).value);
  return sealed::crypto::sha256(b);
}
}
int main(int argc,char** argv) try {
  using namespace std::literals;
  bool inspect=argc==5 && argv[1]=="inspect"sv;
  bool advance=argc==7 && argv[1]=="advance-twice-dedicated-pcr15"sv;
  if (!inspect && !advance) {
    std::cerr<<"Usage sealed-tpm-bench inspect SRK_HEX NV_HEX AK_HEX\n"
               "Or advance-twice-dedicated-pcr15 SRK_HEX NV_HEX AK_HEX PIN EXPECTED_COUNT\n";
    return 2;
  }
  auto srk=index(argv[2],0x81),nv=index(argv[3],1),ak=index(argv[4],0x81);
  require(ak!=srk);
  rlimit zero{0,0};
  require(!setrlimit(RLIMIT_CORE,&zero) && !prctl(PR_SET_DUMPABLE,0));
  if (advance) require(!mlockall(MCL_CURRENT|MCL_FUTURE));
  Device transport;
  Physical rig;
  rig.ctx=transport.get();
  rig.parent=transport.existing(srk); rig.nv=transport.existing(nv); rig.ak=transport.existing(ak);
  auto fingerprint=sealed::codec::hex_encode(identity(rig));
  if (inspect) { std::cout<<fingerprint<<"\n"; return 0; }
  require(fingerprint==argv[5]);
  auto expected=number(argv[6],10);
  struct stat st{};
  require(!fstat(STDIN_FILENO,&st) && S_ISFIFO(st.st_mode));
  for (Index pos=0;pos<rig.credential.size();) {
    auto n=::read(STDIN_FILENO,rig.credential.data()+pos,rig.credential.size()-pos);
    require(n>0);
    pos+=static_cast<Index>(n);
  }
  Byte extra=0;
  require(::read(STDIN_FILENO,&extra,1)==0 && sealed::codec::hex_encode(identity(rig))==fingerprint);
  exercise_epochs(rig,expected);
  std::cout<<"Dedicated TPM bench passed two advances, previous blob and cached session rejection.\n";
  return 0;
} catch (...) {
  std::cerr<<"Stopped. Verify the physical counter and PCR state independently before any retry.\n";
  return 1;
}
