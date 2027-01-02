#pragma once
#include <stddef.h>
#include <stdint.h>

// Desktop preview ledger only. An ID occupies 32 lower-case digits and LF.
enum { SEALED_DISPATCH_IDS = 2048, SEALED_DISPATCH_ROW = 33 };

static inline int sealed_dispatch_valid_row(const uint8_t* row, size_t length) {
  if (!row || length != SEALED_DISPATCH_ROW || row[32] != '\n') return 0;
  for (size_t i = 0; i < 32; ++i) {
    const uint8_t c = row[i];
    if (!(('0' <= c && c <= '9') || ('a' <= c && c <= 'f'))) return 0;
  }
  return 1;
}

// Called only for a matching SQLCipher message row. Verification of an
// outgoing ACK sets status 1 and clears its wire in the same transaction.
// A PUT, local cancellation or a missing record is not ACK evidence.
static inline int sealed_dispatch_acknowledged(int64_t direction, int64_t status,
                                               int64_t wire_bytes) {
  return direction == 0 && status == 1 && wire_bytes == 0;
}

// Size after inserting one new ID, or zero if it cannot be admitted. Below
// capacity keep every ID. At capacity remove only distinct positive matches.
static inline size_t sealed_dispatch_size_after_insert(size_t used, size_t confirmed) {
  if (used > SEALED_DISPATCH_IDS || confirmed > used) return 0;
  if (used < SEALED_DISPATCH_IDS) return used + 1;
  if (!confirmed) return 0;
  return used - confirmed + 1;
}
