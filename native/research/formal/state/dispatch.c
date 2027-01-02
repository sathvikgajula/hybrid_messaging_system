#include "sealed/dispatch_capacity.h"
#include <assert.h>

int main(void) {
  uint8_t row[SEALED_DISPATCH_ROW];
  size_t nbytes, pos;
  __CPROVER_havoc_object(&row);
  __CPROVER_havoc_object(&nbytes);
  __CPROVER_havoc_object(&pos);
  __CPROVER_assume(pos < 32);
  if (sealed_dispatch_valid_row(row, nbytes)) {
    assert(nbytes == sizeof(row) && row[32] == 10);
    assert((row[pos] >= 48 && row[pos] <= 57) || (row[pos] >= 97 && row[pos] <= 102));
  }

  size_t used, matches;
  int64_t direction, status, wire_bytes;
  __CPROVER_havoc_object(&used);
  __CPROVER_havoc_object(&matches);
  __CPROVER_havoc_object(&direction);
  __CPROVER_havoc_object(&status);
  __CPROVER_havoc_object(&wire_bytes);

  const size_t n = sealed_dispatch_size_after_insert(used, matches);
  assert(n <= 2048 && n * SEALED_DISPATCH_ROW <= 67584);
  if (used > 2048 || matches > used) {
    assert(n == 0);
  } else if (used < 2048) {
    assert(n == used + 1);
  } else if (matches == 0) {
    assert(n == 0);
  } else {
    assert(n > 0 && n - 1 + matches == 2048);
  }

  // With 2,047 unknown IDs the last row is the only possible candidate.
  const int ack = sealed_dispatch_acknowledged(direction, status, wire_bytes);
  const size_t after = sealed_dispatch_size_after_insert(2048, (size_t)ack);
  if (direction != 0 || status != 1 || wire_bytes != 0) {
    assert(!ack && after == 0);
  } else {
    assert(ack == 1 && after == 2048);
  }
}
