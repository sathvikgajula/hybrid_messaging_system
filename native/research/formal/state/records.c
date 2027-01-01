#include "sealed/record_bounds.h"
#include <assert.h>

static void check_rows(size_t n, size_t at, uint32_t rows, uint32_t width) {
  if (sealed_rows_fit(n, at, rows, width)) {
    size_t end = at + (size_t)rows * width;
    assert(end <= n);
    if (rows) assert(end > at && end - at >= width);
  } else {
    assert(at > n || (uint64_t)rows * width > n - at);
  }
}

int main(void) {
  size_t n, at, width;
  uint32_t rows;
  __CPROVER_havoc_object(&n);
  __CPROVER_havoc_object(&at);
  __CPROVER_havoc_object(&width);
  __CPROVER_havoc_object(&rows);
  // Query::bytes rejects SQLCipher blobs over one MiB. The offset and
  // field length are unrestricted, including values above that bound.
  __CPROVER_assume(n <= 1024 * 1024);
  if (sealed_field_fits(n, at, width)) {
    assert(at <= n && width <= n);
    assert(at + width <= n);
    if (width) assert(at + (width - 1) < n);
  } else {
    assert(at > n || width > n - at);
  }

  // Two KEM seed lists, consumed one-time IDs, KEM history and skipped keys.
  if (rows <= 1024) check_rows(n, at, rows, 8 + 64);
  if (rows <= 65536) check_rows(n, at, rows, 8 + 32);
  if (rows <= 3) check_rows(n, at, rows, 64 + 1184);
  if (rows <= 1024) check_rows(n, at, rows, 8 + 1 + 8 + 32);
}
