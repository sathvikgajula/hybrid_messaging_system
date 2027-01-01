#pragma once

// Sealed V3 — Narrow, Typed, Authoritative C++23 Desktop Application Bridge C ABI
//
// Security boundary:
// - Renderer (React / WebView) is strictly UNTRUSTED.
// - Every cryptographic decision, production gate (`can_send_direct`, `can_send_group`,
//   `permissionless`), vault lock/unlock, outbox quota/pre-admission, and OS permission
//   check lives exclusively in C++23 native code.
// - Narrow allowlisted command names ONLY; bounded payload sizes (64 KiB max);
//   profile-token binding prevents stale/cross-profile replay across lock/unlock;
//   zero raw keys, signing seeds, or raw passphrase copies ever returned to JS.
// - Native OS file dialogs (`NSOpenPanel` / `NSSavePanel`) run in C++/ObjC++, returning
//   only a single user-picked path per operation (no recursive filesystem scope).

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SealedDesktopBridge SealedDesktopBridge;

// Create a desktop bridge bound to a specific vault directory.
// If `passphrase_file` is non-null and non-empty, reads the 0600 single-use file,
// immediately unlinks it, cleanses the buffer, and unlocks the vault on startup.
// `preview_home` (optional) specifies the isolated private-preview directory.
SealedDesktopBridge* sealed_bridge_create(const char* vault_root,
                                          const char* passphrase_file,
                                          const char* preview_home);

// Tear down active calls, stop mic/camera hardware, wipe transient state, lock vault, free.
void sealed_bridge_destroy(SealedDesktopBridge* bridge);

// Invoke a narrow allowlisted command with a UTF-8 JSON object argument (<= 65536 bytes).
// Writes a heap-allocated UTF-8 JSON response object into `*out_json`:
//   {"ok":true,"state_version":N,"correlation_id":"...","data":{...}}
//   {"ok":false,"state_version":N,"correlation_id":"...","error_code":"...","error":"..."}
// Returns 0 on protocol-level success (check JSON "ok"), non-zero only on fatal null args.
// Caller MUST release `*out_json` with `sealed_bridge_free_string`.
int sealed_bridge_invoke(SealedDesktopBridge* bridge,
                         const char* command,
                         const char* profile_token,
                         const char* correlation_id,
                         const char* args_json,
                         char** out_json);

void sealed_bridge_free_string(char* str);

// Main-thread host ABI. view is borrowed from the native host, never from JS.
// Both rectangles are arrays of four normalized doubles (x, y, width, height).
// Two empty rectangles remove the surface. Returns 1 only when attached.
int sealed_bridge_set_video_surface(SealedDesktopBridge* bridge, const char* profile_token,
                                    const char* call_id, void* view,
                                    const double remote[4], const double local[4]);

// Non-blocking binary video frame poll (does NOT acquire main bridge->mu).
// Returns packed SFRG header+pixel bytes (or empty if no new frame since last_*_seq).
// Caller MUST release `*out_buf` with `sealed_bridge_free_bytes`.
int sealed_bridge_poll_video_frame(SealedDesktopBridge* bridge,
                                   const char* profile_token,
                                   uint32_t last_remote_seq,
                                   uint32_t last_local_seq,
                                   uint8_t** out_buf,
                                   size_t* out_len);

void sealed_bridge_free_bytes(uint8_t* buf);

#ifdef __cplusplus
}
#endif
