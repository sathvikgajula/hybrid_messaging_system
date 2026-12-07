#include "sealed/framing.hpp"
#include "sim_link.hpp"
#include <algorithm>
#include <iostream>

namespace {
using namespace sealed::framing;
void expect(bool v) { if(!v) throw std::runtime_error("framing expectation failed"); }
template<class F> void reject(F f) {
    try { f(); } catch(const Invalid&) { return; }
    throw std::runtime_error("unexpected acceptance");
}
constexpr std::array<std::uint16_t,1> kinds{9},extensions{3};
const Policy policy{7,kinds,extensions,1024};
void cbor() {
    // RFC 8949 section 4.2.1 preferred argument sizes and key ordering.
    validate_application_map(Bytes{0xa3,0,0x17,0x18,24,0x19,1,0,0x19,1,0,0x83,0x21,0xf5,0xf6});
    validate_application_map(Bytes{0xa1,0,0x64,0xf0,0x9f,0x98,0x80});
    for(auto invalid:std::vector<Bytes>{
        {},{0x9f,0xff},{0xbf,0xff},{0xa0,0},{0xa1,1},{0xa2,0,0,0,1},{0xa2,1,0,0,0},
        {0xa1,0x61,0x61,1},{0xa1,0x18,0,0},{0xa1,0,0x18,23},{0xa1,0,0x19,0,255},
        {0xa1,0,0x1a,0,0,1,0},{0xa1,0,0x5f,0xff},{0xa1,0,0xc0,0},{0xa1,0,0xf9,0x3e,0},
        {0xa1,0,0x62,0xc0,0x80},{0xa1,0,0x63,0xed,0xa0,0x80},{0xa1,0,0x64,0xf4,0x90,0x80,0x80},
        {0xa1,0,0x62,0xe2,0x82},{0xa1,0,0x5b,255,255,255,255,255,255,255,255},
        {0xba,255,255,255,255}})
        reject([&]{validate_application_map(invalid);});
    Bytes deep{0xa1,0}; deep.insert(deep.end(),12,0x81); deep.push_back(1);
    reject([&]{validate_application_map(deep);});
    Bytes items{0xa1,0,0x99,0x10,0}; items.resize(items.size()+4096,0);
    reject([&]{validate_application_map(items);});
    Bytes too_big(max_body);
    std::array<Field,1> big{{{42,too_big}}};
    reject([&]{encode_opaque_fields(big);});
}
// Deterministic local transport: a schedule selects byte slices. No sockets,
// wall clock or OS callbacks; exact, lost, duplicated and truncated deliveries.
void simulate(View frame,std::span<const std::pair<std::size_t,std::size_t>> schedule,Reader& r) {
    for(auto [at,n]:schedule) r.push(frame.subspan(at,n));
}
void frames() {
    Bytes value{0,255};
    std::array<Field,2> fields{{{1,{}},{256,value}}};
    auto payload=encode_opaque_fields(fields);
    expect(payload==Bytes{0xa2,1,0x40,0x19,1,0,0x42,0,255});
    std::array<Extension,2> ex{{{3,true,value},{99,false,{}}}};
    auto f=encode(9,ex,payload,policy);
    auto other=encode(9,{},Bytes{0xa0},policy);
    sealed::test::SimLink link;
    link.post(0,20,f); link.post(0,10,other); link.post(0,20,f);
    expect(!link.poll(9) && link.poll(10)==other && !link.poll(19));
    expect(link.poll(20)==f && link.poll(20)==f && !link.poll(20));
    reject([&]{link.post(UINT64_MAX,1,f);});
    for(unsigned i=0;i<64;++i) link.post(0,0,{});
    reject([&]{link.post(0,0,{});});
    auto got=parse(f,policy);
    expect(got.count==2 && got.version==7 && got.kind==9 && got.extensions[0].critical &&
           std::ranges::equal(got.payload,payload) && std::ranges::equal(got.extensions[0].value,value));
    for(std::size_t cut=0;cut<=f.size();++cut) {
        Reader r(1024);
        std::array<std::pair<std::size_t,std::size_t>,2> fragments{{{0,cut},{cut,f.size()-cut}}};
        simulate(f,fragments,r);
        expect(std::ranges::equal(parse(r.finish(),policy).payload,payload));
    }
    Reader lost; lost.push(View(f).first(f.size()-1)); reject([&]{lost.finish();});
    Reader dup; dup.push(f); reject([&]{dup.push(value);}); reject([&]{dup.finish();});
    Reader huge; reject([&]{huge.push(Bytes{255,255,255,255});}); reject([&]{huge.push(f);});
    for(std::size_t n=0;n<f.size();++n) reject([&]{parse(View(f).first(n),policy);});
    auto extra=f; extra.push_back(0); reject([&]{parse(extra,policy);});
    auto version=f; version[5]^=1; reject([&]{parse(version,policy);});
    auto kind=f; kind[7]^=1; reject([&]{parse(kind,policy);});
    auto count=f; count[8]=17; reject([&]{parse(count,policy);});
    auto critical=f; critical[15]|=0x80; reject([&]{parse(critical,policy);});
    auto duplicate=f; duplicate[16]=3; reject([&]{parse(duplicate,policy);});
    auto extlen=f; extlen[11]=0xff; reject([&]{parse(extlen,policy);});
    Policy narrow=policy; narrow.body_limit=f.size()-5;
    reject([&]{parse(f,narrow);}); reject([&]{encode(9,ex,payload,narrow);});
    narrow.body_limit=f.size()-4; expect(parse(f,narrow).count==2);
    std::swap(fields[0],fields[1]); reject([&]{encode_opaque_fields(fields);});
}
}
int main() { try { cbor(); frames(); } catch(const std::exception& e){ std::cerr<<e.what()<<'\n'; return 1; } }
