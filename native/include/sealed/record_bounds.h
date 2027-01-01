#pragma once
#include <stddef.h>
#include <stdint.h>

// Subtract only after validating the cursor. If a range is refused, callers
// must leave the cursor unchanged. Never construct an end pointer first.
static inline int sealed_field_fits(size_t size, size_t at, size_t width) {
  return at <= size && width <= size - at;
}

// SLDS1 and SLKS1 store 32-bit counts and fixed-width rows. Promote before
// multiplying so this check also works with a 32-bit size_t.
static inline int sealed_rows_fit(size_t size, size_t at, uint32_t count, uint32_t width) {
  return width != 0 && at <= size && (uint64_t)count * width <= size - at;
}
