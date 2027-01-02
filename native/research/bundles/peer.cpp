#include "sealed/direct_session.hpp"
#include "sparse_turn.hpp"
#include <iostream>
#include <stdexcept>

using namespace sealed::direct;
using sealed::crypto::SigningKey;
using sealed::crypto::Bytes;

struct Identity {
  SigningKey owner = SigningKey::generate();
  SigningKey device = SigningKey::generate();
  Bytes root = owner.export_public();
  Bytes key = device.export_public();
  DeviceId id = derive_device_id(key);
  Bytes credential = issue_device_credential(derive_account_id(root),id,{},id,0,0,
                                             1000,3000,{},root,key,owner);
};

template<class F> void rejects(F run) {
  try { run(); }
  catch (const std::exception&) { return; }
  throw std::runtime_error("unexpected acceptance");
}

Bytes turn(DirectSession& from, DirectSession& to, std::size_t mtu, const Bytes& old_ack) {
  using namespace sealed::research;
  const auto epoch = sparse::next_epoch(to);
  const Bytes body(80, 6);
  sparse::Sender staged(std::move(from), body, mtu);
  require(from.is_terminated() && staged.count() > 3);
  unsigned deliveries = 0;
  auto consume = [&](View clear) {
    require(sealed::crypto::ct_equal(clear, body));
    ++deliveries;
  };
  std::vector<Bytes> frames;
  for (Index i = 0; i < staged.count(); ++i) {
    const auto chunk = staged.next().value();
    require(chunk.size() <= mtu);
    frames.emplace_back(chunk.begin(),chunk.end());
  }
  // All but one fragment survive the first contact, then the receiver restarts.
  {
    sparse::Receiver interrupted(to, mtu);
    for (Index i = 1; i < frames.size(); ++i)
      require(!interrupted.put(frames[i], consume));
    require(!deliveries && sparse::next_epoch(to) == epoch);
  }
  using Clock = std::chrono::steady_clock;
  using namespace std::chrono_literals;
  auto now = Clock::now();
  // At the exact timeout an incomplete set cannot be spliced into a
  // subsequent contact. A repeated first packet does not extend its life.
  {
    sparse::Receiver gap(to, mtu);
    require(!gap.put(frames.front(), consume, now));
    rejects([&] { (void)gap.put(frames[1], consume, now-1s); });
    const auto expiry = now + sparse::assembly_limit(mtu);
    require(!gap.put(frames.front(), consume, expiry-1s));
    for (Index i=1; i<frames.size(); ++i)
      require(!gap.put(frames[i], consume, expiry+5s*(int(i)-1)));
    require(!deliveries && sparse::next_epoch(to) == epoch);
  }
  sparse::Receiver rx(to, mtu);
  rejects([&] { rx.put(View(frames[0]).first(12), consume); });
  auto altered = frames.back();
  altered.back() ^= 1;
  for (Index i = 0; i + 1 < frames.size(); ++i) require(!rx.put(frames[i], consume));
  rejects([&] { rx.put(altered, consume); });
  require(!deliveries && sparse::next_epoch(to) == epoch);
  now = Clock::now();
  require((frames.size()-1)*5 > 60);
  std::optional<Bytes> ack;
  for (int pass = 1; pass < 3; ++pass) {
    for (const auto& f : frames) require(sealed::crypto::ct_equal(staged.next().value(), f));
    for (auto it = frames.rbegin(); it != frames.rend(); ++it) {
      now += 5s;
      if (auto reply = rx.put(*it, consume, now)) {
        if (ack) require(*ack == *reply);
        ack = std::move(reply);
      }
    }
    require(ack && deliveries == 1 && to.recv_epoch() == epoch);
  }
  auto invalid = *ack;
  invalid.back() ^= 1;
  rejects([&] { (void)staged.confirm(invalid); });
  if (!old_ack.empty()) rejects([&] { (void)staged.confirm(old_ack); });
  require(from.is_terminated());
  from = staged.confirm(*ack);
  require(from.send_epoch() == epoch && !staged.next());
  rejects([&] { (void)staged.confirm(*ack); });
  return *ack;
}

int main() try {
  Identity a, b;
  PrekeyStore keys;
  (void)keys.generate_spk(1);
  (void)keys.generate_opks(1,1);
  auto bundle = keys.export_bundle(b.id,b.credential,b.device,1,1000,3000);
  auto init = DirectSession::initiate(a.id,a.credential,a.device,bundle,b.root,{},Bytes{1},2000);
  auto acc = DirectSession::accept(b.id,b.credential,keys,init.init_wire,a.root,{},2000);
  auto exchange = [](DirectSession& from, DirectSession& to, Bytes message, unsigned flags) {
    auto sent = from.encrypt_message(message);
    if (sent.at(8) != flags || sent.size()>64000) throw std::runtime_error("unexpected header");
    std::cout << sent.size() << '\n';
    std::cout.write(reinterpret_cast<const char*>(sent.data()),sent.size()).flush();
    Bytes received(sent.size());
    if (!std::cin.read(reinterpret_cast<char*>(received.data()),received.size()) || received!=sent)
      throw std::runtime_error("wire mismatch");
    auto opened = to.decrypt_message(received);
    if (!sealed::crypto::ct_equal(opened.plaintext.view(),message))
      throw std::runtime_error("message mismatch");
  };
  exchange(init.session,acc.session,Bytes{5,6},0);
  exchange(acc.session,init.session,Bytes(500,8),3);
  exchange(init.session,acc.session,Bytes(900,1),1);
  const auto ack = turn(acc.session,init.session,120,{});
  (void)turn(init.session,acc.session,192,ack);
  (void)turn(acc.session,init.session,120,ack);
  {
    sealed::research::sparse::Sender lost(std::move(init.session),Bytes{1},120);
    std::size_t sent = 0;
    while (lost.next()) ++sent;
    sealed::research::require(sent == lost.count() * sealed::research::sparse::max_passes);
  }
  sealed::research::require(init.session.is_terminated());
  std::cerr << "Sparse D2b turns passed at 120 and 192 bytes\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << e.what() << '\n';
  return 1;
}
