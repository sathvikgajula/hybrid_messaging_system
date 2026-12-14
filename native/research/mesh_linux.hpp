#pragma once
#include "mesh.hpp"
#include <cerrno>
#include <cstdlib>
#include <dlfcn.h>
#include <filesystem>
#include <fstream>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

// Linux development driver. Only local TTY and BlueZ system D-Bus I/O.
namespace sealed::research::mesh915 {
inline void isolated() {
  bool loopback=false;
  for (auto& nic:std::filesystem::directory_iterator("/sys/class/net")) {
    std::ifstream f(nic.path()/"flags");
    unsigned flags=0;
    require(bool(f>>std::hex>>flags));
    if (flags&IFF_LOOPBACK) loopback=true;
    else require(!(flags&IFF_UP));
  }
  require(loopback);
}
class Serial final:public Radio {
  int fd=-1;
  termios saved{};
  bool wait(short events,Deadline until) {
    while (Clock::now()<until) {
      pollfd p{fd,events,0};
      auto left=std::chrono::duration_cast<std::chrono::milliseconds>(until-Clock::now()).count();
      int rc=::poll(&p,1,static_cast<int>(std::clamp<long long>(left,1,1000)));
      if (rc<0 && errno==EINTR) continue;
      require(rc>=0 && !(p.revents&(POLLERR|POLLNVAL|POLLHUP)));
      if (p.revents&events) return true;
    }
    return false;
  }
 public:
  explicit Serial(const std::string& path) {
    require(path.starts_with("/dev/") && path.find("..")==std::string::npos);
    fd=::open(path.c_str(),O_RDWR|O_NOCTTY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    require(fd>=0);
    try {
      require(::tcgetattr(fd,&saved)==0 && ::ioctl(fd,TIOCEXCL)==0);
      auto raw=saved;
      ::cfmakeraw(&raw);
      raw.c_cflag|=CLOCAL|CREAD;
      raw.c_cflag&=~CRTSCTS;
      require(::cfsetispeed(&raw,B115200)==0 && ::cfsetospeed(&raw,B115200)==0 &&
              ::tcsetattr(fd,TCSAFLUSH,&raw)==0);
    } catch (...) { ::close(fd); throw; }
  }
  Serial(const Serial&)=delete;
  ~Serial() override { ::tcsetattr(fd,TCSANOW,&saved); ::ioctl(fd,TIOCNXCL); ::close(fd); }
  void write_packet(View data) override {
    require(!data.empty() && data.size()<=512);
    Bytes b{0x94,0xc3};
    codec::append_u16(b,static_cast<std::uint16_t>(data.size()));
    append(b,data);
    auto until=Clock::now()+5s;
    for (Index pos=0;pos<b.size();) {
      require(wait(POLLOUT,until));
      auto n=::write(fd,b.data()+pos,b.size()-pos);
      if (n<0 && (errno==EAGAIN || errno==EINTR)) continue;
      require(n>0);
      pos+=static_cast<Index>(n);
    }
  }
  std::optional<Bytes> read_packet(Deadline until) override {
    Bytes b;
    Index total=0;
    while (wait(POLLIN,b.empty()?until:std::max(until,frame_deadline))) {
      Byte c=0;
      auto n=::read(fd,&c,1);
      if (n<0 && (errno==EAGAIN || errno==EINTR)) continue;
      require(n==1);
      if (b.empty()) {
        if (c!=0x94) continue;
        frame_deadline=Clock::now()+1s;
      } else if (b.size()==1 && c!=0xc3) {
        if (c!=0x94) b.clear();
        continue;
      }
      b.push_back(c);
      if (b.size()==4) {
        total=256u*b[2]+b[3];
        if (!total || total>512) { b.clear(); continue; }
      }
      if (b.size()>4 && b.size()==total+4) return Bytes(b.begin()+4,b.end());
    }
    return {};
  }
 private:
  Deadline frame_deadline{};
};

// Stable libsystemd ABI subset. Dynamic loading keeps BlueZ optional for USB.
// Connection, pairing and service discovery are performed by the local operator.
struct sd_bus;
struct sd_bus_message;
struct sd_bus_error;
class Bluez final:public Radio {
  struct Library {
    void* h=dlopen("libsystemd.so.0",RTLD_NOW|RTLD_LOCAL);
    ~Library() { if (h) dlclose(h); }
    template<class F> F* symbol(const char* name) {
      require(h!=nullptr);
      auto p=reinterpret_cast<F*>(dlsym(h,name));
      require(p!=nullptr);
      return p;
    }
  } lib;
  using Msg=sd_bus_message;
  using Str=const char*;
  using Prop=int(sd_bus*,Str,Str,Str,Str,sd_bus_error*,char**);
  using Flag=int(sd_bus*,Str,Str,Str,Str,sd_bus_error*,char,void*);
  static constexpr Str service="org.bluez", iface="org.bluez.GattCharacteristic1";
  sd_bus* bus=nullptr;
  const std::string tx,rx;
  void check(const std::string& path,Str type,Str uuid) {
    char* s=nullptr;
    require(lib.symbol<Prop>("sd_bus_get_property_string")(bus,service,path.c_str(),
      type,"UUID",nullptr,&s)>=0 && s);
    std::unique_ptr<char,decltype(&std::free)> value(s,std::free);
    require(std::string_view(value.get())==uuid);
  }
  Bytes call(const std::string& path,Str method,View data) {
    auto drop=lib.symbol<Msg*(Msg*)>("sd_bus_message_unref");
    Msg* msg=nullptr;
    require(lib.symbol<int(sd_bus*,Msg**,Str,Str,Str,Str)>("sd_bus_message_new_method_call")(
      bus,&msg,service,path.c_str(),iface,method)>=0);
    std::unique_ptr<Msg,decltype(drop)> request(msg,drop);
    if (!data.empty()) require(lib.symbol<int(Msg*,char,const void*,size_t)>("sd_bus_message_append_array")(
      msg,'y',data.data(),data.size())>=0);
    require(lib.symbol<int(Msg*,char,Str)>("sd_bus_message_open_container")(msg,'a',"{sv}")>=0 &&
            lib.symbol<int(Msg*)>("sd_bus_message_close_container")(msg)>=0);
    Msg* result=nullptr;
    require(lib.symbol<int(sd_bus*,Msg*,std::uint64_t,sd_bus_error*,Msg**)>("sd_bus_call")(
      bus,msg,5000000,nullptr,&result)>=0);
    std::unique_ptr<Msg,decltype(drop)> response(result,drop);
    if (!data.empty()) return {};
    const void* buf=nullptr;
    size_t size=0;
    require(lib.symbol<int(Msg*,char,const void**,size_t*)>("sd_bus_message_read_array")(
      result,'y',&buf,&size)>0 && size<=512);
    if (!size) return {};
    auto p=static_cast<const Byte*>(buf);
    return Bytes(p,p+size);
  }
  using Close=sd_bus*(sd_bus*);
  Close* close_bus=lib.symbol<Close>("sd_bus_unref");
 public:
  Bluez(const std::string& out,const std::string& in):tx(out),rx(in) {
    require(tx.starts_with("/org/bluez/hci") && tx.size()<=256 && rx.size()<=256);
    auto parent=[](const std::string& s){return s.substr(0,s.rfind('/'));};
    auto srv=parent(tx),dev=parent(srv);
    require(srv==parent(rx) && srv.starts_with(dev+"/service") && dev.find("/dev_")!=std::string::npos &&
            tx.starts_with(srv+"/char") && rx.starts_with(srv+"/char"));
    require(lib.symbol<int(sd_bus**)>("sd_bus_open_system")(&bus)>=0);
    try {
      for (auto name:{"Paired","Connected","ServicesResolved"}) {
        int flag=0;
        require(lib.symbol<Flag>("sd_bus_get_property_trivial")(bus,service,dev.c_str(),
          "org.bluez.Device1",name,nullptr,'b',&flag)>=0 && flag);
      }
      check(srv,"org.bluez.GattService1","6ba1b218-15a8-461f-9fa8-5dcae273eafd");
      check(tx,iface,"f75c76d2-129e-4dad-a1dd-7866124401e7");
      check(rx,iface,"2c55e69e-4993-11ed-b878-0242ac120002");
    } catch (...) { close_bus(bus); throw; }
  }
  Bluez(const Bluez&)=delete;
  ~Bluez() override { close_bus(bus); }
  void write_packet(View v) override { require(!v.empty() && v.size()<=512); call(tx,"WriteValue",v); }
  std::optional<Bytes> read_packet(Deadline until) override {
    while (Clock::now()<until) {
      auto v=call(rx,"ReadValue",{});
      if (!v.empty()) return v;
      std::this_thread::sleep_for(100ms);
    }
    return {};
  }
};
} // namespace sealed::research::mesh915
