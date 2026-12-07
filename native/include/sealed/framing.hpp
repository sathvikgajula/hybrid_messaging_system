#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace sealed::framing {
using Byte=std::uint8_t;
using View=std::span<const Byte>;
using Bytes=std::vector<Byte>;
inline constexpr std::size_t max_body=1024*1024, max_extensions=16;
struct Invalid : std::runtime_error { using std::runtime_error::runtime_error; };
// Synthetic registrations are supplied by the caller, never negotiated.
struct Policy {
    std::uint16_t version;
    std::span<const std::uint16_t> kinds, extensions;
    std::size_t body_limit=max_body;
};
struct Extension { std::uint16_t id; bool critical; View value; };
struct Frame {
    std::uint16_t version,kind;
    std::array<Extension,max_extensions> extensions{};
    std::size_t count{};
    View payload;
};
struct Field { std::uint32_t key; View bytes; };
// Views borrow the original frame. No normalization/re-encoding for verification.
void validate_application_map(View);
Bytes encode_opaque_fields(std::span<const Field> ascending);
Frame parse(View exact_frame,const Policy&);
Bytes encode(std::uint16_t kind,std::span<const Extension>,View canonical_payload,const Policy&);

// Exactly one frame per reader. No socket/clock dependency. A short frame is
// not deliverable; an overrun or invalid declaration permanently fails it.
class Reader {
public:
    explicit Reader(std::size_t body_limit=max_body);
    bool push(View chunk);
    View finish() const;
private:
    Bytes buffer_;
    std::size_t limit_,expected_{};
    bool failed_{};
};
}
