#pragma once
#include <stdint.h>

// Exact Tink AES256_GCM_HKDF_1MB ciphertext envelope. The first segment
// includes the header. Empty plaintext still authenticates one segment.
#define SEALED_RS_MAX_PLAINTEXT UINT64_C(4294967296)
#define SEALED_RS_MIN_CHUNK 4096U
#define SEALED_RS_MAX_CHUNK (4U * 1024U * 1024U)

static inline uint64_t sealed_ciphertext_bytes(uint64_t plain) {
  if (plain > SEALED_RS_MAX_PLAINTEXT) return 0;
  const uint64_t segments = 1 + (plain + 39) / (1048576U - 16U);
  return plain + 40 + 16 * segments;
}

// Return the canonical per-shard length or zero on refusal. Bound the count
// before multiplication even for a manifest with a valid authentication tag.
static inline uint64_t sealed_rs_shard_bytes(uint64_t plain, uint64_t ciphertext,
                                             uint32_t chunk, uint64_t stripes) {
  if (!ciphertext || ciphertext != sealed_ciphertext_bytes(plain) ||
      chunk < SEALED_RS_MIN_CHUNK || chunk > SEALED_RS_MAX_CHUNK || !stripes) return 0;
  const uint64_t maximum = sealed_ciphertext_bytes(SEALED_RS_MAX_PLAINTEXT);
  if (stripes > 1 + (maximum - 1) / (3 * SEALED_RS_MIN_CHUNK)) return 0;
  const uint64_t bytes = stripes * chunk;
  const uint64_t capacity = 3 * bytes;
  if (ciphertext > capacity || capacity - ciphertext >= 3 * chunk) return 0;
  return bytes;
}
