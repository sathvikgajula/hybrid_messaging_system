#include "tink/config/global_registry.h"
#include "tink/keyset_handle.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/streaming_aead_config.h"
#include "tink/streamingaead/streaming_aead_key_templates.h"

#include <iostream>
#include <openssl/opensslv.h>

int main() {
  auto st = crypto::tink::StreamingAeadConfig::Register();
  if (!st.ok()) {
    std::cerr << st.message() << '\n';
    return 1;
  }
  auto kh = crypto::tink::KeysetHandle::GenerateNew(
      crypto::tink::StreamingAeadKeyTemplates::Aes256GcmHkdf1MB(),
      crypto::tink::KeyGenConfigGlobalRegistry());
  if (!kh.ok()) {
    std::cerr << kh.status().message() << '\n';
    return 2;
  }
  auto saead = (*kh)->GetPrimitive<crypto::tink::StreamingAead>(crypto::tink::ConfigGlobalRegistry());
  if (!saead.ok()) {
    std::cerr << saead.status().message() << '\n';
    return 3;
  }
  std::cout << "tink-openssl-probe-ok template=Aes256GcmHkdf1MB openssl_header=" << OPENSSL_VERSION_TEXT
            << '\n';
  return 0;
}
