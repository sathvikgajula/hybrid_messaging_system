#pragma once

/* C ABI for future Swift/Kotlin shells. Does not expose raw vault keys. */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sealed_mobile_session sealed_mobile_session;

enum sealed_mobile_status {
  SEALED_MOBILE_OK = 0,
  SEALED_MOBILE_ERR_LOCKED = 1,
  SEALED_MOBILE_ERR_ARGS = 2,
  SEALED_MOBILE_ERR_INTERNAL = 3
};

/* Opaque 16-byte wakeup token; must not encode account/device/peer/key bytes. */
typedef struct sealed_mobile_wakeup {
  uint8_t token[16];
} sealed_mobile_wakeup;

sealed_mobile_session* sealed_mobile_session_create(void);
void sealed_mobile_session_destroy(sealed_mobile_session* session);

int sealed_mobile_session_unlocked(const sealed_mobile_session* session);
/* Unlock with caller-owned key material; the ABI copies then the caller must wipe. */
int sealed_mobile_session_unlock(sealed_mobile_session* session, const uint8_t* active32,
                                 const uint8_t* history32);
void sealed_mobile_session_lock(sealed_mobile_session* session);

/* Returns SEALED_MOBILE_ERR_LOCKED when locked; never copies key bytes out. */
int sealed_mobile_session_assert_unlocked(const sealed_mobile_session* session);

int sealed_mobile_wakeup_encode(const sealed_mobile_wakeup* wake, uint8_t* out, size_t out_len,
                                size_t* written);
int sealed_mobile_wakeup_decode(const uint8_t* bytes, size_t len, sealed_mobile_wakeup* wake);

/* History-only restore gate: 0 if backup_root looks history-only, else error. */
int sealed_mobile_assert_history_backup_only(const char* backup_root_utf8);

#ifdef __cplusplus
}
#endif
