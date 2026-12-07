#include <charconv>
#include <cstdint>
#include <string_view>
extern "C" int sealed_mls_synthetic_trial(std::uint16_t leaves,std::uint8_t fork);

int main(int argc,char** argv) {
    if(argc!=2 && !(argc==3 && std::string_view(argv[2])=="fork")) return 2;
    std::string_view input(argv[1]);
    std::uint16_t leaves{};
    auto [end,ec]=std::from_chars(input.data(),input.data()+input.size(),leaves);
    if(ec!=std::errc{} || end!=input.data()+input.size()) return 2;
    return sealed_mls_synthetic_trial(leaves,argc==3?1:0);
}
