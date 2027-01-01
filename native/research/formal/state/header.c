#include "sealed/sframe_header.h"
#include <assert.h>

extern uint8_t arbitrary_byte(void);
extern size_t arbitrary_size(void);

int main(void) {
  uint8_t data[34];
  for (size_t i = 0; i < sizeof(data); i++) data[i] = arbitrary_byte();
  size_t n = arbitrary_size();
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
