// Defensive, local-only libFuzzer checks for the native parser in this tree.
#include "sealed/framing.hpp"
#include <algorithm>
#include <cstdlib>
#include <optional>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,std::size_t size) {
    using namespace sealed::framing;
    if(size>8192) return 0;
    View input{data,size};
    constexpr std::array<std::uint16_t,2> ids{1,2};
    Policy p{1,ids,ids,16384};
    try { validate_application_map(input); } catch(const Invalid&) {}
    std::optional<Frame> decoded;
    try { decoded=parse(input,p); } catch(const Invalid&) {}
    if(decoded) {
        auto& f=*decoded;
        auto rebuilt=encode(f.kind,std::span(f.extensions).first(f.count),f.payload,p);
        if(!std::ranges::equal(rebuilt,input)) std::abort();
    }

    // Generate a valid container from arbitrary field contents, then split
    // it at input-driven boundaries. A valid frame must *always* round trip.
    std::array<Field,1> fields{{{size?data[0]:0u,input}}};
    auto payload=encode_opaque_fields(fields);
    auto valid=encode(1,{},payload,p);
    Reader reader(p.body_limit);
    auto cut=size?data[size-1]%valid.size():0;
    reader.push(View(valid).first(cut)); reader.push(View(valid).subspan(cut));
    if(!std::ranges::equal(parse(reader.finish(),p).payload,payload)) std::abort();
    // Also reach the exact CBOR boundary with an invalid/mutated inner value.
    if(size) {
        auto i=9+data[0]%(valid.size()-9); valid[i]^=data[size-1];
        try { parse(valid,p); } catch(const Invalid&) {}
    }
    return 0;
}
