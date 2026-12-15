// Synthetic, dependency-free contract examples. No encryption or network.
#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>

static void check(bool ok) {
    if (!ok) throw std::runtime_error("contract check failed");
}
constexpr std::uint64_t frames(std::uint64_t bytes) {
    return bytes/155 + (bytes%155 != 0);
}
static void row(std::string_view name, std::uint64_t bytes, unsigned recipients) {
    std::cout << name << ',' << bytes << ',' << recipients << ','
              << bytes*recipients << ',' << frames(bytes)*recipients << '\n';
}
int main() {
    static_assert(frames(155)==1 && frames(156)==2 && frames(3584)==24);
    static_assert(frames(5667)==37 && frames(3395)==22);
    // For a single fixed predictor output, tally exact predictions over
    // a complete uniform one-byte innovation. The decoder gets no side info.
    for (unsigned prediction=0; prediction<256; ++prediction) {
        unsigned matches=0;
        for (unsigned actual=0; actual<256; ++actual) {
            matches += prediction==actual;
            const auto residual = prediction ^ actual;
            check((prediction ^ residual)==actual);
        }
        check(matches==1);
    }
    // A coarse 4-bit code has 16 distinct originals per codeword.
    std::array<unsigned,16> histogram{};
    for (unsigned x=0;x<256;++x) ++histogram[x>>4];
    for (auto k:histogram) check(k==16);
    // A 2-of-3 degree-one toy sharing over F_17. Check perfect privacy for
    // one evaluation with uniform mask (including zero). This is not a DPSS proof.
    for (unsigned s=0;s<17;++s) {
        std::array<unsigned,17> observed{}, mixed{};
        for (unsigned a=0;a<17;++a) {
            const auto s1=(s+a)%17, s2=(s+2*a)%17;
            ++observed[s1];
            check((2*s1+17-s2)%17==s);
            for(unsigned b=0;b<17;++b) ++mixed[(2*s1+17-(s+2*b)%17)%17];
        }
        for(auto count:observed) check(count==1);
        for(auto count:mixed) check(count==17);
    }
    std::cout<<"example,bytes_per_destination,destinations,aggregate_bytes,fragments_at_155\n";
    row("toy_exact_operation",32,1);
    row("toy_256_int8",256,1);
    row("toy_256_fp16",512,1);
    row("toy_256_fp16_four_full_length_shares",512,4);
    row("gui_patch_tensor_if_fp16",196*1024*2,1);
    row("rrec1_before_d2b",5+5*32+1+8+1,1);
    row("report_first_turn_veto",5667,1);
    row("report_steady_veto",3395,1);
}
