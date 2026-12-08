// Defensive libFuzzer harness for untrusted binary wire decoders in sealed-network.
#include "sealed/network.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace sealed::network;
  if (size > kMaxDescriptorFileBytes) return 0;
  View input{data, size};
  try {
    auto desc = decode_descriptor_wire(input);
    // Any successfully decoded descriptor MUST round-trip identically through wire encoding.
    auto rebuilt = encode_descriptor_wire(desc);
    if (!std::ranges::equal(rebuilt, input)) {
      std::abort();
    }
    (void)descriptor_digest(desc);
  } catch (const Denied&) {
  } catch (const std::exception&) {
  }
  return 0;
}
