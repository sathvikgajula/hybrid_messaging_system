// Defensive libFuzzer harness for ALL untrusted binary wire decoders in sealed-network.
#include "sealed/network.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace sealed::network;
  if (size == 0 || size > kMaxNetworkWireBytes) return 0;
  // First byte selects target wire decoder so libFuzzer explores all 5 decoders cleanly.
  const std::uint8_t selector = data[0] % 5;
  View input{data + 1, size - 1};
  try {
    switch (selector) {
      case 0: {
        auto desc = decode_descriptor_wire(input);
        auto rebuilt = encode_descriptor_wire(desc);
        if (!std::ranges::equal(rebuilt, input)) std::abort();
        (void)descriptor_digest(desc);
        break;
      }
      case 1: {
        auto cp = decode_checkpoint_wire(input);
        auto rebuilt = encode_checkpoint_wire(cp);
        if (!std::ranges::equal(rebuilt, input)) std::abort();
        (void)checkpoint_digest(cp);
        break;
      }
      case 2: {
        auto end = decode_endorsement_wire(input);
        auto rebuilt = encode_endorsement_wire(end);
        if (!std::ranges::equal(rebuilt, input)) std::abort();
        break;
      }
      case 3: {
        auto tr = decode_trust_transition_wire(input);
        auto rebuilt = encode_trust_transition_wire(tr);
        if (!std::ranges::equal(rebuilt, input)) std::abort();
        break;
      }
      case 4: {
        auto ev = decode_equivocation_wire(input);
        auto rebuilt = encode_equivocation_wire(ev);
        if (!std::ranges::equal(rebuilt, input)) std::abort();
        break;
      }
    }
  } catch (const Denied&) {
  } catch (const std::exception&) {
  }
  return 0;
}
