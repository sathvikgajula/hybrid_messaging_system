#include "sealed/update_manifest.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace sealed::release_update;
  View in{reinterpret_cast<const Byte*>(data), size};

  try {
    (void)decode_root_metadata(in);
  } catch (const std::exception&) {
  }
  try {
    (void)decode_snapshot_metadata(in);
  } catch (const std::exception&) {
  }
  try {
    (void)decode_timestamp_metadata(in);
  } catch (const std::exception&) {
  }
  try {
    (void)decode_targets_metadata(in);
  } catch (const std::exception&) {
  }

  return 0;
}
