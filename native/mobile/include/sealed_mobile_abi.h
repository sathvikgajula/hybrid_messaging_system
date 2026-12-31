#pragma once

/* C ABI for Swift (iOS) and Kotlin/JNI (Android) mobile applications.
 * Vault keys and ML-DSA-65 private keys are generated, wrapped, unwrapped, and
 * cleansed strictly inside native C++ and NEVER cross this C ABI boundary.
 * All entry points are thread-safe per handle and contain C++ exceptions.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sealed_mobile_session sealed_mobile_session;
typedef struct sealed_mobile_vault sealed_mobile_vault;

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

/* --- Low-level key-wrap session API (preserved) --- */

sealed_mobile_session* sealed_mobile_session_create(void);
void sealed_mobile_session_destroy(sealed_mobile_session* session);

int sealed_mobile_session_provision_passphrase(sealed_mobile_session* session,
                                               const uint8_t* passphrase, size_t passphrase_len,
                                               uint8_t* wrapped_out, size_t wrapped_cap,
                                               size_t* wrapped_len_out);

int sealed_mobile_session_unlock_passphrase(sealed_mobile_session* session,
                                            const uint8_t* passphrase, size_t passphrase_len,
                                            const uint8_t* wrapped, size_t wrapped_len);

int sealed_mobile_session_unlocked(const sealed_mobile_session* session);
void sealed_mobile_session_lock(sealed_mobile_session* session);
int sealed_mobile_session_assert_unlocked(const sealed_mobile_session* session);

int sealed_mobile_wakeup_encode(const sealed_mobile_wakeup* wake, uint8_t* out, size_t out_len,
                                size_t* written);
int sealed_mobile_wakeup_decode(const uint8_t* bytes, size_t len, sealed_mobile_wakeup* wake);

int sealed_mobile_assert_history_backup_only(const char* backup_root_utf8);

/* --- Full encrypted-vault mobile client API (backed by sealed-client + SQLCipher schema 12) --- */

/* Frees any heap string returned by *_json APIs (cleanses memory before free). */
void sealed_mobile_free_string(char* str);

int sealed_mobile_vault_create(const char* root_utf8, const uint8_t* passphrase,
                               size_t passphrase_len, const char* label_utf8,
                               sealed_mobile_vault** out_vault);

int sealed_mobile_vault_open(const char* root_utf8, const uint8_t* passphrase,
                             size_t passphrase_len, sealed_mobile_vault** out_vault);

int sealed_mobile_vault_create_pending_link(const char* root_utf8, const uint8_t* passphrase,
                                            size_t passphrase_len, const char* req_out_utf8,
                                            const char* label_utf8, int64_t ttl_seconds,
                                            sealed_mobile_vault** out_vault);

void sealed_mobile_vault_destroy(sealed_mobile_vault* vault);

int sealed_mobile_vault_unlocked(const sealed_mobile_vault* vault);
void sealed_mobile_vault_lock(sealed_mobile_vault* vault);
int sealed_mobile_vault_unlock(sealed_mobile_vault* vault, const uint8_t* passphrase,
                               size_t passphrase_len);

/* Returns JSON string (caller frees via sealed_mobile_free_string). Fails closed when locked. */
int sealed_mobile_vault_status_json(const sealed_mobile_vault* vault, char** out_json);

int sealed_mobile_vault_upsert_contact(sealed_mobile_vault* vault, const char* peer_hex64,
                                       const char* label_utf8, int locally_marked);
int sealed_mobile_vault_remove_contact(sealed_mobile_vault* vault, const char* peer_hex64);
int sealed_mobile_vault_contacts_json(const sealed_mobile_vault* vault, char** out_json);

int sealed_mobile_vault_approve_link(sealed_mobile_vault* vault, const char* req_in_utf8,
                                     const char* cred_out_utf8, int64_t ttl_seconds);
int sealed_mobile_vault_complete_link(sealed_mobile_vault* vault, const char* cred_in_utf8);
int sealed_mobile_vault_devices_json(const sealed_mobile_vault* vault, char** out_json);
int sealed_mobile_vault_rotate_device(sealed_mobile_vault* vault);
int sealed_mobile_vault_revoke_device(sealed_mobile_vault* vault, const char* device_hex64,
                                      const char* rev_out_utf8);

int sealed_mobile_vault_set_privacy(sealed_mobile_vault* vault, uint32_t retention_days,
                                    uint32_t auto_lock_minutes, int hide_previews_when_locked,
                                    int no_clobber_downloads);

int sealed_mobile_vault_backup_export(sealed_mobile_vault* vault, const char* dest_utf8,
                                      const uint8_t* backup_pass, size_t backup_pass_len);
/* Optional out_rows is zero on failure and on a verified completed replay.
   Check the return code to distinguish these outcomes. */
int sealed_mobile_vault_backup_import(sealed_mobile_vault* vault, const char* src_utf8,
                                      const uint8_t* backup_pass, size_t backup_pass_len,
                                      uint32_t* out_rows);

/* --- Bounded-memory encrypted streaming file API (Tink AES256_GCM_HKDF_1MB + 3-of-5 RS) --- */

int sealed_mobile_file_seal(const char* in_file_utf8, const char* obj_dir_utf8,
                            const char* key_out_utf8);
int sealed_mobile_file_repair(const char* shards_dir_utf8, const char* manifest_utf8,
                              const char* key_in_utf8);
int sealed_mobile_file_open(const char* shards_dir_utf8, const char* manifest_utf8,
                            const char* key_in_utf8, const char* out_file_utf8, int no_clobber);

/* --- Identity hygiene, safety numbers, and SLH-DSA-SHAKE-192s recovery anchor verification --- */

int sealed_mobile_normalize_handle(const char* raw_utf8, char** out_canonical);

int sealed_mobile_safety_number(const char* acct_a_hex64, const uint8_t* root_vk_a,
                                size_t root_vk_a_len, const char* acct_b_hex64,
                                const uint8_t* root_vk_b, size_t root_vk_b_len,
                                char** out_digits60);

int sealed_mobile_verify_recovery_anchor(const uint8_t* slra1_wire, size_t slra1_len);

/* --- D2b Direct Messaging Dev-Candidate API (zero private key export across C ABI) --- */

int sealed_mobile_vault_export_root_vk(const sealed_mobile_vault* vault, uint8_t* out_vk,
                                       size_t vk_cap, size_t* out_len);

int sealed_mobile_vault_pin_peer(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                 const uint8_t* peer_root_vk, size_t peer_root_vk_len,
                                 const char* label_utf8);

/* Read the original pin's grouped safety number. Caller frees with sealed_mobile_free_string.
 * Confirmation requires all digits from the peer and the conflict status shown to the user. */
int sealed_mobile_vault_peer_number(const sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                    char** out_number);
int sealed_mobile_vault_confirm_peer(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                     const char* compared, int saw_key_change);

/* For bundle export, send and receive, use separate writable buffers and length
 * fields. If capacity is insufficient, ERR_ARGS reports the required lengths,
 * writes no payload or ACK bytes, and leaves vault state unchanged for retry.
 * Other errors zero supplied lengths. On receive a null buffer has zero
 * capacity. Processing an ACK needs both lengths but no output buffers. */
int sealed_mobile_vault_export_prekey_bundle(sealed_mobile_vault* vault, uint8_t* out_buf,
                                             size_t out_cap, size_t* out_len);

int sealed_mobile_vault_dm_send(sealed_mobile_vault* vault, const char* peer_dev_hex64,
                                const uint8_t* plaintext, size_t plaintext_len,
                                const uint8_t* optional_bundle, size_t optional_bundle_len,
                                uint8_t* wire_out, size_t wire_cap, size_t* wire_len_out);

int sealed_mobile_vault_dm_recv(sealed_mobile_vault* vault, const uint8_t* wire, size_t wire_len,
                                uint8_t* plaintext_out, size_t plaintext_cap,
                                size_t* plaintext_len_out, uint8_t* ack_out, size_t ack_cap,
                                size_t* ack_len_out);

int sealed_mobile_vault_dm_history_json(const sealed_mobile_vault* vault,
                                        const char* peer_dev_hex64, char** out_json);

#ifdef __cplusplus
}
#endif
