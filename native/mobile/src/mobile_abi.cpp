#include "sealed_mobile_abi.h"

#include "sealed/platform.hpp"

#include <cstring>
#include <exception>
#include <new>

struct sealed_mobile_session {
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

int sealed_mobile_session_unlocked(const sealed_mobile_session* session) {
  if (!session) {
    return 0;
  }
  return session->session.unlocked() ? 1 : 0;
}

int sealed_mobile_session_unlock(sealed_mobile_session* session, const uint8_t* active32,
                                 const uint8_t* history32) {
  if (!session || !active32 || !history32) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  try {
    sealed::crypto::Secret active(32);
    sealed::crypto::Secret history(32);
    std::memcpy(active.writable().data(), active32, 32);
    std::memcpy(history.writable().data(), history32, 32);
    session->session.unlock(std::move(active), std::move(history));
    return SEALED_MOBILE_OK;
  } catch (...) {
    return SEALED_MOBILE_ERR_INTERNAL;
  }
}

void sealed_mobile_session_lock(sealed_mobile_session* session) {
  if (session) {
    session->session.lock();
  }
}

int sealed_mobile_session_assert_unlocked(const sealed_mobile_session* session) {
  if (!session) {
    return SEALED_MOBILE_ERR_ARGS;
  }
  return session->session.unlocked() ? SEALED_MOBILE_OK : SEALED_MOBILE_ERR_LOCKED;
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
