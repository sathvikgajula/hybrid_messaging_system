#include "composition.hpp"

int main() {
  try { sealed::planes::Composition invalid(nullptr,320,240); }
  catch (const std::invalid_argument&) { return 0; }
  return 1;
}

// Keep the full submit path in the cross-link even on a headless build machine.
bool draw(sealed::planes::Composition& plane, ID3D11Resource* view, UINT slice) {
  return plane.present(view,slice);
}
