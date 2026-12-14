#include "collaborative.hpp"
#include "test_team.hpp"
#include <iostream>
using namespace sealed::research;
namespace {
void rfc9497() {
  auto read=[](std::string_view s){
    enroll::Element e{};
    auto bytes=sealed::codec::hex_decode(s);
    require(bytes.size()==e.size());
    std::copy(bytes.begin(),bytes.end(),e.begin());
    return e;
  };
  auto key=read("5ebcea5ee37023ccb9fc2d2019f9d7737be85591ae8652ffa9ef0f4d37063b0e");
  auto blind=read("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706");
  auto x=enroll::mul(blind,enroll::hash_to_group(Bytes{0}));
  require(x==read("609a0ae68c15a3cf6903766461307e5c8bb2f95e7e6550e1ffa2dc99e412803c"));
  auto y=enroll::mul(key,x);
  require(y==read("7ec6578ae5120958eb2db1745758ff379e77cb64fe77b0b2d8cc917ea0869c7e"));
  auto result=enroll::finalize(Bytes{0},blind,y);
  require(sealed::codec::hex_encode(result)==
    "527759c3d9366f277d8c6020418d96bb393ba2afb20ff90df23fb7708264e2f3"
    "ab9135e3bd69955851de4b1f9fe8a0973396719b7912ba9ee8aa7d0b5e24bcf6");
}
void run() {
  auto owner=Key::generate();
  Team team(owner,5,8);
  auto r=team.roster(owner);
  enroll::Server server,impostor;
  auto pin=server.pin();
  F secret=F::random();
  cts::Ceremony ceremony(r,3,2,pin,secret);
  std::vector<cts::Local> parties;
  for (Index i=1;i<=r.size();++i) {
    auto& device=team.key(i);
    enroll::Guardian guardian(r,i,3,pin,device),wrong(r,i,3,pin,device);
    auto first=guardian.start();
    require(first.blinded!=wrong.start().blinded);
    rejects([&]{wrong.finish(impostor.evaluate(wrong.start()),device);});
    auto reply=server.evaluate(first);
    auto c=guardian.finish(reply,device);
    rejects([&]{guardian.finish(reply,device);});
    rejects([&]{enroll::verify(r,2,pin,c);});
    auto fake=c; fake.C[0]^=1;
    rejects([&]{ceremony.participate(guardian,fake,device);});
    parties.push_back(ceremony.participate(guardian,c,device));
    rejects([&]{ceremony.participate(guardian,c,device);});
  }
  auto pub=ceremony.publish();
  cts::Registry registry(pub,r,pin);
  auto edited=pub; edited.entries[3].id[1]^=1;
  rejects([&]{cts::Registry bad(edited,r,pin);});
  cts::Circuit mpc(5,2);
  require(cts::recover(pub.pub,mpc,{parties[0],parties[1],parties[3]})==secret);
  rejects([&]{cts::recover(pub.pub,mpc,{parties[0],parties[1]});});
  rejects([&]{cts::recover(pub.pub,mpc,{parties[0],parties[0],parties[2]});});
  int calls=0;
  auto oracle=[&](Points p) {
    p.insert(p.end(),{parties[0].share,parties[4].share});
    auto y=bottom_up::reconstruct(pub.pub,p);
    return ++calls==3?y+F(1):y;
  };
  auto a=parties[1].credential,b=parties[2].credential,c=parties[3].credential;
  rejects([&]{registry.trace({a,b},2,1,oracle);});
  rejects([&]{registry.trace({a,a,c},2,1,oracle);});
  auto forged=b; forged.d=forged.d+F(1);
  rejects([&]{registry.trace({a,forged,c},2,1,oracle);});
  require(!calls);
  auto proof=registry.trace({a,b,c},2,1,oracle);
  require(proof.size()==2 && proof[0].member==1 && proof[1].member==5);
  cts::Registry independent(pub,r,pin);
  independent.verify(proof);
  rejects([&]{ independent.verify({proof[0],proof[0]}); });
  auto wrong=proof; wrong[1].member=4;
  rejects([&]{ independent.verify(wrong); });
  wrong=proof; wrong[0].x=wrong[0].x+F(1);
  rejects([&]{ independent.verify(wrong); });
}
}
int main() {
  require(sodium_init()>=0);
  rfc9497(); run();
  std::cout<<"RFC 9497, blind enrollment, private interpolation and public CTS checks passed\n";
}
