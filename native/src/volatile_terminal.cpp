// Linux, one process per conversation. No database, identity import, transcript or resumption.
#include "sealed/direct_session.hpp"
#include "sealed/recovery.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <ctime>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

namespace {
using namespace sealed::direct;
namespace crypto = sealed::crypto;
constexpr std::size_t max_frame = 65536;
constexpr std::size_t max_line = 1024;
constexpr std::array<Byte, 5> hello{'S','V','T','1','I'}, ready{'S','V','T','1','R'};

void require(bool ok) {
  if (!ok) throw std::runtime_error("session ended");
}

void show(std::string_view s) {
  while (!s.empty()) {
    const auto n = write(STDOUT_FILENO, s.data(), s.size());
    require(n > 0);
    s.remove_prefix(static_cast<std::size_t>(n));
  }
}

struct Socket {
  int fd;
  explicit Socket(int descriptor) : fd(descriptor) { require(fd >= 0); }
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  ~Socket() { close(fd); }
};

Socket open_link(bool listen_mode, std::uint16_t port) {
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  auto* address = reinterpret_cast<const sockaddr*>(&addr);
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (listen_mode) {
    Socket server(fd);
    require(bind(fd, address, sizeof(addr)) == 0 && listen(fd, 1) == 0);
    show("Waiting on loopback.\n");
    return Socket(accept4(fd, nullptr, nullptr, SOCK_CLOEXEC));
  }
  if (fd < 0 || connect(fd, address, sizeof(addr)) != 0) {
    if (fd >= 0) close(fd);
    throw std::runtime_error("connect");
  }
  return Socket(fd);
}

void send_frame(int fd, View data) {
  require(!data.empty() && data.size() <= max_frame);
  auto put = [fd](View v) {
    while (!v.empty()) {
      auto n = send(fd, v.data(), v.size(), MSG_NOSIGNAL);
      require(n > 0);
      v = v.subspan(static_cast<std::size_t>(n));
    }
  };
  const auto size = htonl(static_cast<std::uint32_t>(data.size()));
  put({reinterpret_cast<const Byte*>(&size), sizeof(size)});
  put(data);
}

Bytes receive_frame(int fd) {
  auto get = [fd](void* p, std::size_t n) {
    require(recv(fd, p, n, MSG_WAITALL) == static_cast<ssize_t>(n));
  };
  std::uint32_t size{};
  get(&size, sizeof(size));
  size = ntohl(size);
  require(size && size <= max_frame);
  Bytes frame(size);
  get(frame.data(), frame.size());
  return frame;
}

std::string_view printable(View v) {
  require(!v.empty() && v.size() <= max_line &&
          std::all_of(v.begin(), v.end(), [](Byte b){ return b >= 32 && b <= 126; }));
  return {reinterpret_cast<const char*>(v.data()), v.size()};
}

View read_line(crypto::Secret& line) {
  auto n = read(STDIN_FILENO, line.writable().data(), line.writable().size());
  require(n > 1 && line.view()[static_cast<std::size_t>(n - 1)] == '\n');
  return line.view().first(static_cast<std::size_t>(n - 1));
}

DirectSession pair(int fd, bool responder) {
  auto root = crypto::SigningKey::generate();
  auto device = crypto::SigningKey::generate();
  const auto vk = root.export_public(), dv = device.export_public();
  const auto account = derive_account_id(vk), id = derive_device_id(dv);
  send_frame(fd, vk);
  const auto peer = receive_frame(fd);
  require(peer.size() == vk.size() && peer != vk);
  (void)crypto::VerificationKey::import_raw(peer);
  show("Compare the entire safety number in person or over an independent authenticated channel.\n");
  show(sealed::recovery::compute_safety_number(account, vk, derive_account_id(peer), peer));
  show("\nType MATCH only after verifying.\n");
  crypto::Secret confirmation(16);
  require(printable(read_line(confirmation)) == "MATCH");
  const std::int64_t now = std::time(nullptr);
  require(now > 60);
  const auto cert = issue_device_credential(account, id, {}, id, 0, 0, now - 60,
                                            now + 3600, {}, vk, dv, root);
  if (responder) {
    PrekeyStore store;
    (void)store.generate_spk(1);
    (void)store.generate_opks(1, 1);
    send_frame(fd, store.export_bundle(id, cert, device, 1, now - 60, now + 3600));
    auto accepted = DirectSession::accept(id, cert, store, receive_frame(fd), peer, {}, now);
    require(crypto::ct_equal(accepted.dm0_plaintext.view(), hello));
    send_frame(fd, accepted.session.encrypt_message(ready));
    return std::move(accepted.session);
  }
  auto init = DirectSession::initiate(id, cert, device, receive_frame(fd), peer, {}, hello, now);
  send_frame(fd, init.init_wire);
  auto response = init.session.decrypt_message(receive_frame(fd));
  require(response.key_confirmed_now && crypto::ct_equal(response.plaintext.view(), ready));
  return std::move(init.session);
}

void chat(int fd, DirectSession& session) {
  show("Paired. Printable ASCII only. Enter /quit to end.\n");
  for (;;) {
    pollfd fds[]{{fd, POLLIN, 0}, {STDIN_FILENO, POLLIN, 0}};
    require(poll(fds, 2, 300000) > 0);
    if (fds[0].revents) {
      auto msg = session.decrypt_message(receive_frame(fd));
      auto text = printable(msg.plaintext.view());
      show("Peer > ");
      show(text);
      show("\n");
    }
    if (fds[1].revents) {
      crypto::Secret line(max_line + 1);
      auto data = read_line(line);
      if (printable(data) == "/quit") return;
      send_frame(fd, session.encrypt_message(data));
    }
  }
}
}  // namespace

int main(int argc, char** argv) {
  using namespace std::literals;
  if (argc != 3 || (argv[1] != "listen"sv && argv[1] != "connect"sv)) {
    show("Usage sealed-volatile-terminal listen|connect PORT\n");
    return 2;
  }
  const std::string_view arg(argv[2]);
  std::uint16_t port{};
  auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), port);
  if (ec != std::errc{} || end != arg.data() + arg.size() || port == 0) return 2;
  termios tty{};
  const rlimit none{0, 0};
  if (!isatty(STDOUT_FILENO) || tcgetattr(STDIN_FILENO, &tty) || !(tty.c_lflag & ICANON) ||
      setrlimit(RLIMIT_CORE, &none) || prctl(PR_SET_DUMPABLE, 0) ||
      mlockall(MCL_CURRENT | MCL_FUTURE)) {
    show("Refusing startup. Requires a canonical terminal, dump protection and locked memory.\n");
    return 3;
  }
  try {
    alarm(3600);
    const bool responder = argv[1] == "listen"sv;
    const auto connection = open_link(responder, port);
    const timeval timeout{180, 0};
    for (int option : {SO_RCVTIMEO, SO_SNDTIMEO})
      require(setsockopt(connection.fd, SOL_SOCKET, option, &timeout, sizeof(timeout)) == 0);
    auto session = pair(connection.fd, responder);
    chat(connection.fd, session);
    session.terminate();
    return 0;
  } catch (...) {
    show("Session stopped. No resumption.\n");
    return 1;
  }
}
