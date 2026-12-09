#include "sealed/direct_session.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace sealed::direct;
  View in{reinterpret_cast<const Byte*>(data), size};

  (void)inspect_wire_kind(in);
  (void)verify_sld2m_has_no_public_signature(in);

  try {
    (void)DirectSession::deserialize(in);
  } catch (const std::exception&) {
  }

  try {
    (void)PrekeyStore::deserialize(in);
  } catch (const std::exception&) {
  }

  static const Bytes dummy_root(kMlDsaPkBytes, 0x11);
  static const RevocationList empty_rev;
  try {
    (void)verify_slcr1(in, dummy_root, 1796800000);
  } catch (const std::exception&) {
  }
  try {
    (void)verify_slrv1(in, dummy_root);
  } catch (const std::exception&) {
  }
  try {
    (void)verify_prekey_bundle(in, dummy_root, empty_rev, 1796800000);
  } catch (const std::exception&) {
  }

  return 0;
}
