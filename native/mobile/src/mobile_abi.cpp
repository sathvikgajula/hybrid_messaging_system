#include "sealed_mobile_abi.h"

#include "sealed/platform.hpp"

#include <cstring>
#include <exception>
#include <mutex>
#include <new>

namespace {
constexpr size_t kMaxWrappedBlob = 4096;
}  // namespace

struct sealed_mobile_session {
  mutable std::mutex mu;
  sealed::platform::Session session;
};

extern "C" {

sealed_mobile_session* sealed_mobile_session_create(void) {
  try {
    return new sealed_mobile_session();
  } catch (...) {
    return nullptr;
  }
}

void sealed_mobile_session_destroy(sealed_mobile_session* session) {
  delete session;
}

int sealed_mobile_session_provision_passphrase(sealed_mobile_session* session,
                                               const uint8_t* passphrase, size_t passphrase_len,
                                               uint8_t* wrapped_out, size_t wrapped_cap,
                                               size_t* wrapped_len_out) {
  if (!session || !passphrase || passphrase_len == 0 ||
      passphrase_len > sealed::platform::kMaxPassphraseBytes || !wrapped_out || !wrapped_len_out) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    auto active = sealed::crypto::random_secret(32);
    auto history = sealed::crypto::random_secret(32);
    auto wrapped = sealed::platform::wrap_with_passphrase(
        sealed::crypto::View{passphrase, passphrase_len}, active.view(), history.view());
    if (wrapped.blob.size() > wrapped_cap) {
      return SEALED_MOBILE_ERR_ARGS;
    }
    std::memcpy(wrapped_out, wrapped.blob.data(), wrapped.blob.size());
    *wrapped_len_out = wrapped.blob.size();
    session->session.unlock(std::move(active), std::move(history));
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_session_unlock_passphrase(sealed_mobile_session* session,
                                            const uint8_t* passphrase, size_t passphrase_len,
                                            const uint8_t* wrapped, size_t wrapped_len) {
  if (!session || !passphrase || passphrase_len == 0 ||
      passphrase_len > sealed::platform::kMaxPassphraseBytes || !wrapped || wrapped_len == 0 ||
      wrapped_len > kMaxWrappedBlob) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    sealed::platform::WrappedKeys wk;
    wk.kind = sealed::platform::ProtectorKind::passphrase_wrap;
    wk.blob.assign(wrapped, wrapped + wrapped_len);
    sealed::crypto::Secret active(32);
    sealed::crypto::Secret history(32);
    sealed::platform::unwrap_with_passphrase(sealed::crypto::View{passphrase, passphrase_len}, wk,
                                             active, history);
    session->session.unlock(std::move(active), std::move(history));
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_AUTH;
  }
}

int sealed_mobile_session_unlocked(const sealed_mobile_session* session) {
  if (!session) {
    return 0;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    return session->session.unlocked() ? 1 : 0;
  } catch (...) {
    return 0;
  }
}

void sealed_mobile_session_lock(sealed_mobile_session* session) {
  if (!session) {
    return;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    session->session.lock();
  } catch (...) {
  }
}

int sealed_mobile_session_assert_unlocked(const sealed_mobile_session* session) {
  if (!session) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    std::lock_guard<std::mutex> lock(session->mu);
    return session->session.unlocked() ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_LOCKED;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_wakeup_encode(const sealed_mobile_wakeup* wake, uint8_t* out, size_t out_len,
                                size_t* written) {
  if (!wake || !out || !written) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    sealed::platform::OpaqueWakeup w{};
    std::memcpy(w.token.data(), wake->token, 16);
    auto bytes = sealed::platform::encode_opaque_wakeup(w);
    if (bytes.size() > out_len) {
      return SEALED_MOBILE_ERR_ARGS;
    }
    std::memcpy(out, bytes.data(), bytes.size());
    *written = bytes.size();
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_wakeup_decode(const uint8_t* bytes, size_t len, sealed_mobile_wakeup* wake) {
  if (!bytes || !wake) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    auto decoded = sealed::platform::decode_opaque_wakeup(sealed::crypto::View{bytes, len});
    std::memcpy(wake->token, decoded.token.data(), 16);
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

int sealed_mobile_assert_history_backup_only(const char* backup_root_utf8) {
  if (!backup_root_utf8) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    sealed::platform::assert_history_backup_only(backup_root_utf8);
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

}  // extern "C"
