#include "sealed/sframe_header.h"
#include <assert.h>


int main(void) {
  uint8_t data[34];
  __CPROVER_havoc_object(&data);
  size_t n;
  __CPROVER_havoc_object(&n);
  __CPROVER_assume(n <= sizeof(data));
  uint64_t k = 99, c = 101;
  size_t used = sealed_sframe_header(data, n, &k, &c);
  unsigned a = data[0] / 16, b = data[0] % 16;
  size_t length = 1 + (a < 8 ? 0 : a - 7) + (b < 8 ? 0 : b - 7);
  if (n < length + 17) {
    assert(used == 0 && k == 99 && c == 101);
  } else {
    assert(used == length && used <= 17 && used + 16 < n);
    if (a < 8) assert(k == a);
    if (b < 8) assert(c == b);
  }
}
