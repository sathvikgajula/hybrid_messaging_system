#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <vector>

namespace sealed::storage {

// next is the first slot beyond all accepted objects. Earlier missing
// slots stay eligible until a verified receive consumes that exact slot.
struct InboxProgress {
    static constexpr std::size_t max_gaps = 256;
    static constexpr std::uint64_t max_probe = 64;
    static constexpr std::uint64_t limit = std::numeric_limits<std::int64_t>::max();
    std::uint64_t next = 0;
    std::vector<std::uint64_t> gaps;
};

struct InboxSlot {
    std::array<std::uint8_t, 32> peer;
    std::uint64_t next;
    std::uint64_t seq;
};

}  // namespace sealed::storage

namespace sealed::preview_transport {

// A restart need not restart the scan from the same distant slot. This
// clock only schedules probes. It can never establish delivery.
inline std::uint64_t first_inbox_round() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

// Per-peer poll. A miss never advances durable state. At most one extra
// fetch per idle poll, alternating a search ahead with a late-slot check.
class InboxPoll {
    using Progress = storage::InboxProgress;
    std::uint64_t next_;
    std::size_t room_;
    std::optional<std::uint64_t> revisit_;
    std::uint64_t ahead_ = 0;
    bool missed_ = false;
    unsigned remaining_;

 public:
    InboxPoll(const Progress& progress, std::uint64_t round, unsigned budget)
        : next_(progress.next), room_(Progress::max_gaps - progress.gaps.size()), remaining_(budget) {
        if (progress.gaps.size() > Progress::max_gaps || next_ > Progress::limit)
            throw std::runtime_error("invalid mailbox progress");
        if (round % 4 == 2 && !progress.gaps.empty())
            revisit_ = progress.gaps[(round / 4) % progress.gaps.size()];
        if (round % 4 == 0) {
            // Give the nearest two slots a turn every 16 polls regardless
            // of when a busy inbox first encountered a gap. Rotate the rest.
            const auto turn = (round / 4) % 4;
            ahead_ = turn < 2 ? turn + 1
                              : 3 + (2 * (round / 16) + turn - 2) % (Progress::max_probe - 2);
        }
    }

    std::optional<std::uint64_t> take() {
        if (!remaining_) return std::nullopt;
        --remaining_;
        if (revisit_) {
            const auto slot = revisit_;
            revisit_.reset();
            return slot;
        }
        if (!missed_) return next_ < Progress::limit ? std::optional{next_} : std::nullopt;
        if (!ahead_ || ahead_ > room_ || ahead_ >= Progress::limit - next_) return std::nullopt;
        const auto slot = next_ + ahead_;
        ahead_ = 0;
        return slot;
    }

    void missing(std::uint64_t seq) {
        if (seq >= next_) missed_ = true;
    }
    std::uint64_t next() const { return next_; }
    void accepted(std::uint64_t seq) {
        if (seq < next_) {
            ++room_;
            return;
        }
        room_ -= seq - next_;
        next_ = seq + 1;
        missed_ = false;
        ahead_ = 1;
    }
};
}  // namespace sealed::preview_transport
