#include "mesh_linux.hpp"
#include "mesh_drill.hpp"
#include <charconv>
#include <iostream>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

using namespace sealed::research;
using namespace sealed::research::mesh915;
namespace {
std::uint32_t parse(std::string_view s,int base) {
  std::uint32_t result=0;
  auto [p,ec]=std::from_chars(s.data(),s.data()+s.size(),result,base);
  require(ec==std::errc{} && p==s.data()+s.size());
  return result;
}
struct Local final:Radio {
  Radio& io;
  explicit Local(Radio& r):io(r) {}
  void write_packet(View v) override { isolated(); io.write_packet(v); }
  std::optional<Bytes> read_packet(Deadline d) override { isolated(); return io.read_packet(d); }
};
}
int main(int argc,char** argv) try {
  if (argc!=7 && argc!=8) {
    std::cerr<<"Usage sealed-mesh check|start-veto-drill|answer-veto-drill LOCAL_HEX PEER_HEX CHANNEL "
                "serial /dev/ttyACM0 | ble TO_PATH FROM_PATH\n";
    return 2;
  }
  std::string_view command=argv[1],kind=argv[5];
  require(command=="check" || command=="start-veto-drill" || command=="answer-veto-drill");
  Address addr{parse(argv[2],16),parse(argv[3],16),parse(argv[4],10)};
  addr.check();
  isolated();
  rlimit none{0,0};
  require(!setrlimit(RLIMIT_CORE,&none) && !prctl(PR_SET_DUMPABLE,0) &&
          !mlockall(MCL_CURRENT|MCL_FUTURE));
  std::ifstream swaps("/proc/swaps");
  std::string line;
  require(bool(std::getline(swaps,line)) && !std::getline(swaps,line) && swaps.eof());
  alarm(3600);
  std::unique_ptr<Radio> radio;
  if (argc==7 && kind=="serial") {
    std::string path=argv[6];
    require(path.starts_with("/dev/ttyUSB") || path.starts_with("/dev/ttyACM"));
    radio=std::make_unique<Serial>(path);
    std::this_thread::sleep_for(3s);
  } else if (argc==8 && kind=="ble") radio=std::make_unique<Bluez>(argv[6],argv[7]);
  else return 2;
  Local local(*radio);
  Meshtastic port(local,addr);
  port.start();
  std::cout<<"Radio configuration checks passed.\n"<<std::flush;
  if (command=="check") return 0;
  require(isatty(STDIN_FILENO) && isatty(STDOUT_FILENO));
  bool responder=command=="answer-veto-drill";
  Drill(port).run(responder,[](const std::string& number) {
    std::cout<<"Compare this entire safety number in person. Type MATCH only if equal.\n"
             <<number<<'\n'<<std::flush;
    char answer[8]{};
    return std::cin.getline(answer,sizeof(answer)) && std::string_view(answer)=="MATCH";
  });
  std::cout<<(responder?"Signed test veto queued. Check the initiator for receipt.\n":
                        "Authenticated test veto accepted. Recovery blocked.\n");
  return 0;
} catch (...) {
  std::cerr<<"Stopped. Check isolation, locked memory, pairing, configuration and link. No fallback.\n";
  return 1;
}
