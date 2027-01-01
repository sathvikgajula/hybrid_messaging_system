#include "sealed/shard_layout.h"
#include <assert.h>

static void check(uint64_t plain, uint64_t ciphertext, uint64_t count, uint32_t chunk) {
  const uint64_t n = sealed_rs_shard_bytes(plain, ciphertext, chunk, count);
  if (n) {
    assert(plain <= SEALED_RS_MAX_PLAINTEXT && ciphertext >= plain + 56);
    assert(ciphertext <= SEALED_RS_MAX_PLAINTEXT + 40 + 4097 * 16);
    assert(count && n == count * chunk);
    assert(3 * n >= ciphertext && 3 * (n - chunk) < ciphertext);
    assert(5 * n >= ciphertext);
  }
}

int main(void) {
  uint64_t plain, ciphertext, count;
  __CPROVER_havoc_object(&plain);
  __CPROVER_havoc_object(&ciphertext);
  __CPROVER_havoc_object(&count);
  // Check all sizes at minimum, default and maximum supported chunks.
  check(plain, ciphertext, count, 4096);
  check(plain, ciphertext, count, 262144);
  check(plain, ciphertext, count, 4194304);
  assert(sealed_rs_shard_bytes(0, 56, 4096, 1) == 4096);
  assert(sealed_rs_shard_bytes(4294967296ULL, 4295032888ULL, 262144, 5462) == 5462ULL * 262144);
}
