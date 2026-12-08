#pragma once

/* C ABI for Swift/Kotlin mobile shells.
 * Vault keys are generated, wrapped, unwrapped, and cleansed strictly inside the
 * native platform layer and NEVER cross this C ABI boundary.
 * All entry points are thread-safe per session handle and contain C++ exceptions.
 */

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
  SEALED_MOBILE_ERR_AUTH = 3,
  SEALED_MOBILE_ERR_INTERNAL = 4
};

/* Opaque 16-byte wakeup token; must not encode account/device/peer/key bytes. */
typedef struct sealed_mobile_wakeup {
  uint8_t token[16];
} sealed_mobile_wakeup;

sealed_mobile_session* sealed_mobile_session_create(void);
void sealed_mobile_session_destroy(sealed_mobile_session* session);

/* Provision fresh random active+history vault keys inside native code, wrap them
 * with Argon2id SLWK v2 under passphrase, output the authenticated wrapped blob,
 * and leave the session unlocked. Raw vault keys never cross the ABI.
 */
int sealed_mobile_session_provision_passphrase(sealed_mobile_session* session,
                                               const uint8_t* passphrase, size_t passphrase_len,
                                               uint8_t* wrapped_out, size_t wrapped_cap,
                                               size_t* wrapped_len_out);

/* Unwrap an SLWK v2 passphrase blob inside native code and unlock the session.
 * Rejects weak/excessive KDF parameters, tampered envelopes, and wrong passphrases.
 */
int sealed_mobile_session_unlock_passphrase(sealed_mobile_session* session,
                                            const uint8_t* passphrase, size_t passphrase_len,
                                            const uint8_t* wrapped, size_t wrapped_len);

int sealed_mobile_session_unlocked(const sealed_mobile_session* session);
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
