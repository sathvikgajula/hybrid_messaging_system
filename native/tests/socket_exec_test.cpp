// By default no network access is required. The separate --accept case uses loopback.
// Execute a fresh copy while the parent owns sockets, with a dup as a positive control.
#include "../src/transport_socket.hpp"
#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
#include "../src/macos_helper_spawn.hpp"
#endif
#endif

#include <cstdlib>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/wait.h>

namespace {
void check(bool ok, const char* message) {
  if (!ok) {
    std::cerr << "socket-exec: " << message << '\n';
    std::exit(1);
  }
}

bool is_socket(int fd) {
  int type = 0;
  socklen_t len = sizeof(type);
  return ::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
}

void reap(pid_t pid) {
  int status = 0;
  pid_t result;
  do {
    result = ::waitpid(pid, &status, 0);
  } while (result < 0 && errno == EINTR);
  check(result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child check");
}
}  // namespace

int main(int argc, char** argv) {
  if (argc == 5) {
    if (is_socket(std::stoi(argv[2])) || is_socket(std::stoi(argv[3]))) return 2;
    const bool inherited = is_socket(std::stoi(argv[4]));
    if (std::string_view(argv[1]) == "exec") return inherited ? 0 : 3;
    char marker = 0;
    if (inherited || ::read(STDIN_FILENO, &marker, 1) != 1 || marker != 'Q') return 4;
    return ::write(STDOUT_FILENO, "A", 1) == 1 ? 0 : 5;
  }

  const int tcp = sealed::transport::detail::ipv4_socket(SOCK_STREAM);
  int peer = -1;
  int listener = -1;
  if (argc == 2 && std::string_view(argv[1]) == "--accept") {
    listener = sealed::transport::detail::ipv4_socket(SOCK_STREAM);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof(addr);
    check(listener >= 0 && ::bind(listener, reinterpret_cast<sockaddr*>(&addr), size) == 0 &&
              ::listen(listener, 1) == 0 &&
              ::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &size) == 0,
          "loopback listener");
    const auto flags = ::fcntl(listener, F_GETFD);
    check(flags >= 0 && (flags & FD_CLOEXEC), "listener close-on-exec");
    check(::connect(tcp, reinterpret_cast<sockaddr*>(&addr), size) == 0, "loopback connect");
    peer = sealed::transport::detail::accept_socket(listener);
  } else {
    peer = sealed::transport::detail::ipv4_socket(SOCK_DGRAM);
  }
  const int control = ::dup(tcp);  // dup clears FD_CLOEXEC
  check(tcp >= 0 && peer >= 0 && control >= 0, "socket creation");
  auto a = std::to_string(tcp), b = std::to_string(peer), c = std::to_string(control);
  char mode[] = "exec";
  char* args[] = {argv[0], mode, a.data(), b.data(), c.data(), nullptr};
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::execv(args[0], args);
    ::_exit(127);
  }
  check(pid > 0, "fork");
  reap(pid);

#if defined(__APPLE__) && TARGET_OS_OSX
  // The helper must exclude even a socket that has not yet been flagged.
  int in[2], out[2];
  check(::pipe(in) == 0 && ::pipe(out) == 0, "pipes");
  char helper[] = "helper";
  args[1] = helper;
  pid_t child = -1;
  check(sealed::streaming_files::detail::spawn_helper(child, args, in[0], out[1]), "spawn");
  ::close(in[0]);
  ::close(out[1]);
  check(::write(in[1], "Q", 1) == 1, "helper request");
  ::close(in[1]);
  char marker = 0;
  check(::read(out[0], &marker, 1) == 1 && marker == 'A', "helper response");
  ::close(out[0]);
  reap(child);
#endif

  check(is_socket(tcp) && is_socket(peer) && is_socket(control), "parent sockets");
  if (listener >= 0) ::close(listener);
  ::close(control);
  ::close(peer);
  ::close(tcp);
  std::cout << "socket-exec-ok\n";
}
