#ifndef SEALED_SFRAME_HEADER_H
#define SEALED_SFRAME_HEADER_H
#include <stddef.h>
#include <stdint.h>

// RFC 9605 section 4.3. The profile requires a nonempty encrypted payload
// followed by a 16-byte tag. On failure neither output is modified.
static inline size_t sealed_sframe_header(const uint8_t* data, size_t size,
                                          uint64_t* kid, uint64_t* counter) {
  if (size == 0) return 0;
  const uint8_t config = data[0];
  const size_t nk = (config & 128u) ? 1u + ((config >> 4) & 7u) : 0u;
  const size_t nc = (config & 8u) ? 1u + (config & 7u) : 0u;
  const size_t end = 1u + nk + nc;
  if (size <= end + 16u) return 0;
  uint64_t k = nk ? 0u : (config >> 4) & 7u;
  uint64_t c = nc ? 0u : config & 7u;
  for (size_t i = 0; i < nk; ++i) k = (k << 8) | data[1u + i];
  for (size_t i = 0; i < nc; ++i) c = (c << 8) | data[1u + nk + i];
  *kid = k;
  *counter = c;
  return end;
}
#endif
