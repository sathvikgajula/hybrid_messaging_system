#include "control.hpp"
using namespace sealed::planes;
int main(int argc,char** argv) try {
  gst_init(&argc,&argv);
  try {
    Graph tx(std::string(linux_enc)+compressed);
    Graph rx(std::string(feed)+linux_dec);
    std::cout<<"vaapi=graph-only\n";
  } catch(const std::exception& e) {
    std::cout<<"vaapi=unavailable "<<e.what()<<'\n';
  }
  auto local=[](const auto& wire,auto){return wire;};
  sealed::planes::control::exercise(local);
  return 0;
} catch(const std::exception& e) {
  std::cerr<<e.what()<<'\n';
  return 1;
}
