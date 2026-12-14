// Separate pseudoterminals exercise the real executable without a transcript file.
#include <arpa/inet.h>
#include <csignal>
#include <iostream>
#include <poll.h>
#include <pty.h>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace {
void check(bool ok) {
  if (!ok) throw std::runtime_error("terminal integration failed");
}

std::string free_port() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  check(fd >= 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof(a);
  auto* p = reinterpret_cast<sockaddr*>(&a);
  check(bind(fd, p, len) == 0 && getsockname(fd, p, &len) == 0);
  close(fd);
  return std::to_string(ntohs(a.sin_port));
}

struct Peer {
  int fd = -1;
  pid_t pid;
  std::string received;
  Peer(const char* exe, const char* mode, const std::string& port) : pid(forkpty(&fd, nullptr, nullptr, nullptr)) {
    if (!pid) {
      execl(exe, exe, mode, port.c_str(), static_cast<char*>(nullptr));
      _exit(127);
    }
    check(pid > 0);
  }
  Peer(const Peer&) = delete;
  ~Peer() {
    close(fd);
    kill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
  }
  bool until(const std::string& expected) {
    while (received.find(expected) == std::string::npos) {
      if (received.find("Refusing startup.") != std::string::npos) return false;
      pollfd p{fd, POLLIN, 0};
      check(poll(&p, 1, 8000) == 1);
      char buf[256];
      auto n = read(fd, buf, sizeof(buf));
      check(n > 0 && received.size() < 4096);
      received.append(buf, static_cast<std::size_t>(n));
    }
    return true;
  }
  void send(const std::string& line) {
    check(write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()));
  }
  std::string number() {
    check(until("Type MATCH"));
    auto start = received.find("channel.\r\n");
    check(start != std::string::npos);
    auto digits = received.substr(start + 10, 71);
    check(digits.size() == 71 && digits.find_first_not_of("0123456789 ") == std::string::npos);
    return digits;
  }
};
}  // namespace

int main(int argc, char** argv) try {
  check(argc == 2);
  std::string previous;
  for (int round = 0; round < 2; ++round) {
    auto port = free_port();
    Peer listener(argv[1], "listen", port);
    if (!listener.until("Waiting on loopback.")) {
      std::cerr << "Terminal startup protection unavailable. Pairing test skipped.\n";
      return 77;
    }
    Peer client(argv[1], "connect", port);
    auto value = client.number();
    check(value == listener.number() && value != previous);
    previous = value;
    if (!round) {
      client.send("CANCEL\n");
      listener.send("MATCH\n");
      check(client.until("Session stopped.") && listener.until("Session stopped."));
      continue;
    }
    listener.send("MATCH\n");
    client.send("MATCH\n");
    check(listener.until("Paired.") && client.until("Paired."));
    client.send("sent by client\n");
    check(listener.until("Peer > sent by client"));
    listener.send("sent by listener\n");
    check(client.until("Peer > sent by listener"));
    client.send("/quit\n");
    check(listener.until("Session stopped."));
  }
  std::cout << "volatile-terminal-ok\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
