#include "sealed/call_signal.hpp"
#include "sealed/preview_inbox.hpp"

#include <iostream>
#include <set>

namespace {
void check(bool condition) {
  if (!condition) throw std::runtime_error("inbox poll regression");
}
}

int main() {
  using sealed::preview_transport::InboxPoll;
  using sealed::storage::InboxProgress;
  // A completely idle peer costs at most one extra probe every four polls.
  std::set<std::uint64_t> offsets;
  unsigned requests = 0;
  for (unsigned round = 0; round < 4096; ++round) {
    InboxPoll poll({}, round, 16);
    while (const auto seq = poll.take()) {
      ++requests;
      if (*seq) offsets.insert(*seq);
      poll.missing(*seq);
    }
    check(poll.next() == 0);
  }
  check(requests == 5120 && offsets.size() == 64 && *offsets.rbegin() == 64);
  std::cout << requests << " idle lookups over 4096 polls\n";

  for (unsigned start = 0; start < 496; ++start) {
    bool one = false, two = false;
    for (unsigned round = start; round < start + 16; ++round) {
      InboxPoll poll({249, {}}, round, 8);
      check(poll.take() == 249);
      poll.missing(249);
      const auto next = poll.take();
      one |= next == 250;
      two |= next == 251;
    }
    check(one && two);
  }

  InboxProgress progress{300, {}};
  for (unsigned i = 0; i < InboxProgress::max_gaps; ++i) progress.gaps.push_back(i);
  std::set<std::uint64_t> revisited;
  for (unsigned round = 0; round < 1024; ++round) {
    InboxPoll poll(progress, round, 8);
    while (const auto seq = poll.take()) {
      check(*seq <= 300);
      if (*seq < 300) revisited.insert(*seq);
      poll.missing(*seq);
    }
  }
  check(revisited.size() == InboxProgress::max_gaps);
  InboxPoll last({InboxProgress::limit - 1, {}}, 0, 8);
  check(last.take() == InboxProgress::limit - 1);
  last.missing(InboxProgress::limit - 1);
  check(!last.take());
  for (auto budget : {8u, 16u}) {
    InboxPoll poll({}, 0, budget);
    for (unsigned i = 0; i < budget; ++i) {
      check(poll.take() == i);
      poll.accepted(i);
    }
    check(!poll.take());
  }
  using namespace sealed::preview_call;
  check(!allow_live_signal(SignalKind::offer, true) && !allow_live_signal(SignalKind::accept, true));
  check(allow_live_signal(SignalKind::end, true) && allow_live_signal(SignalKind::reject, true));
  check(allow_live_signal(SignalKind::offer, false));
}
