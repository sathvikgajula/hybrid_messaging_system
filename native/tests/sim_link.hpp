#pragma once
#include "sealed/framing.hpp"
#include <algorithm>
#include <optional>

namespace sealed::test {
// A one-direction, virtual-time test link. Independent packet delays model
// reordering; callers model loss by omission and duplicates by two sends.
class SimLink {
public:
    using Tick=std::uint64_t;
    void post(Tick now,Tick delay,framing::View packet) {
        if(delay>UINT64_MAX-now || events_.size()>=64 || packet.size()>65536-bytes_)
            throw framing::Invalid("simulated link capacity");
        Event e{now+delay,{packet.begin(),packet.end()}};
        auto it=std::upper_bound(events_.begin(),events_.end(),e.when,
            [](Tick t,const Event& x){return t<x.when;});
        events_.insert(it,std::move(e)); bytes_+=packet.size();
    }
    std::optional<framing::Bytes> poll(Tick now) {
        if(events_.empty() || events_.front().when>now) return {};
        auto out=std::move(events_.front().packet); events_.erase(events_.begin());
        bytes_-=out.size(); return out;
    }
private:
    struct Event { Tick when; framing::Bytes packet; };
    std::vector<Event> events_;
    std::size_t bytes_{};
};
}
