#include "mesh_linux.hpp"
#include "mesh_drill.hpp"
#include "test_team.hpp"
#include <condition_variable>
#include <future>
#include <iostream>
#include <mutex>
#include <pty.h>

using namespace sealed::research::mesh915;
namespace {
void tty() {
  int master=-1,slave=-1;
  char path[128]{};
  require(openpty(&master,&slave,path,nullptr,nullptr)==0);
  {
    Serial port(path);
    port.write_packet(Bytes{0x18,0x01});
    Bytes got(6);
    require(::read(master,got.data(),6)==6 && got==Bytes{0x94,0xc3,0,2,0x18,1});
    Bytes stream{1,2,0x94,0xc3,2,1,0x94,0x94,0xc3,0,2,0x38,1};
    require(::write(master,stream.data(),stream.size())==static_cast<ssize_t>(stream.size()));
    require(port.read_packet(Clock::now()+1s)==Bytes{0x38,1});
    rejects([&]{port.write_packet(Bytes(513));});
  }
  ::close(master); ::close(slave);
  rejects([]{Bluez bad("/incorrect","/path");});
}
Bytes wrap(unsigned key,View data) {
  Bytes b; pb::bytes(b,key,data); return b;
}
struct Fake final:Radio {
  std::deque<Bytes> queue;
  bool wifi=false,wrong=false,busy=false;
  void write_packet(View data) override {
    pb::Message request(data);
    if (request.has(3)) {
      queue.push_back(wrap(3,Bytes{8,10}));
      queue.push_back(wrap(5,wrap(4,Bytes{8,Byte(wifi)})));
      // region US, tx_enabled and ignore_mqtt.
      queue.push_back(wrap(5,wrap(6,Bytes{56,1,72,1,0xc0,6,1})));
      queue.push_back(wrap(9,wrap(1,{})));
      queue.push_back(wrap(10,Bytes{18,0,24,1}));
      Bytes done; pb::number(done,7,request.num(3)^unsigned(wrong)); queue.push_back(done);
    } else {
      pb::Message p(request.data(1));
      require(p.num(2,5)==11 && p.num(10)==1 && pb::Message(p.data(4)).num(1)==256);
      Bytes q; pb::number(q,4,p.num(6,5)); pb::number(q,1,busy);
      queue.push_back(wrap(11,q));
    }
  }
  std::optional<Bytes> read_packet(Deadline) override {
    require(!queue.empty());
    auto result=queue.front(); queue.pop_front(); return result;
  }
};
void packets() {
  rejects([]{pb::Message bad(Bytes{0x80});});
  rejects([]{pb::Message bad(Bytes{0x12,0x04,0});});
  rejects([]{(void)pb::Message(Bytes{8,1,8,1}).num(1);});
  Address a{10,11,0};
  Fake radio;
  Meshtastic port(radio,a);
  auto f=fragment(Bytes(48,9),mtu)[0];
  rejects([&]{port.send_fragment(f);});
  port.start();
  port.send_fragment(f);
  auto tx=packet({11,10,0},f,3);
  auto data=pb::Message(tx).data(1);
  Bytes p{13,11,0,0,0};
  append(p,data);
  radio.queue.push_back(wrap(2,p));
  require(port.read_fragment()==f);
  require(!extract({12,11,0},p) && !extract({10,11,1},p));
  pb::number(p,14,1);
  require(!extract(a,p));
  radio.queue.push_back(Bytes{0x40,1});
  rejects([&]{(void)port.read_fragment();});
  rejects([&]{port.send_fragment(f);});
  for (int failure=0;failure<3;++failure) {
    Fake sim;
    sim.wifi=failure==0; sim.wrong=failure==1; sim.busy=failure==2;
    Meshtastic local(sim,a);
    if (!sim.busy) rejects([&]{local.start();});
    else { local.start(); rejects([&]{local.send_fragment(f);}); }
  }
}
struct Pipe final:TransportHAL::MeshPort {
  Pipe():MeshPort(radio_limits) {}
  Pipe* peer=nullptr;
  std::mutex mutex;
  std::condition_variable ready;
  std::deque<Bytes> queue;
  void send_fragment(View frame) override {
    std::lock_guard lock(peer->mutex);
    peer->queue.emplace_back(frame.begin(),frame.end());
    peer->ready.notify_one();
  }
  std::optional<Bytes> read_fragment() override {
    std::unique_lock lock(mutex);
    require(ready.wait_for(lock,30s,[&]{return !queue.empty();}));
    auto v=queue.front(); queue.pop_front(); return v;
  }
};
void drill() {
  Pipe a,b;
  a.peer=&b; b.peer=&a;
  std::string first,second;
  auto other=std::async(std::launch::async,[&]{
    Drill(b).run(true,[&](auto& s){ second=s; return true; });
  });
  Drill(a).run(false,[&](auto& s){ first=s; return true; });
  other.get();
  require(!first.empty() && first==second && a.queue.empty() && b.queue.empty());
}
}
int main() try {
  tty(); packets(); drill();
  std::cout<<"Meshtastic PTY, protobuf, D2b and signed device veto passed\n";
} catch(const std::exception& e) {
  std::cerr<<e.what()<<'\n'; return 1;
}
