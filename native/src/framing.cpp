#include "sealed/framing.hpp"
#include <algorithm>
#include <utility>

namespace sealed::framing {
namespace {
void require(bool ok,const char* why) { if (!ok) throw Invalid(why); }
class Cursor {
public:
    explicit Cursor(View in):remaining(in){}
    View take(std::uint64_t n) {
        require(n<=remaining.size(),"truncated field");
        auto out=remaining.first(static_cast<std::size_t>(n)); remaining=remaining.subspan(out.size()); return out;
    }
    std::uint64_t uint(unsigned width) {
        std::uint64_t result=0;
        for(auto b:take(width)) result=(result<<8)|b;
        return result;
    }
    View remaining;
};
void be(Bytes& out,std::uint64_t n,unsigned width) {
    while(width) { --width; out.push_back(static_cast<Byte>(n>>(width*8))); }
}
void check_utf8(View in) {
    Cursor c(in);
    while(!c.remaining.empty()) {
        unsigned b=static_cast<unsigned>(c.uint(1));
        if(b<128) continue;
        require(b>=0xc2 && b<=0xf4,"invalid UTF-8 lead");
        unsigned width=b<0xe0?2:b<0xf0?3:4;
        unsigned cp=b & (0x7f>>width);
        for(auto t:c.take(width-1)) {
            require((t&0xc0)==0x80,"invalid UTF-8 continuation"); cp=(cp<<6)|(t&63);
        }
        require(cp>=(width==2?0x80u:width==3?0x800u:0x10000u) && cp<=0x10ffff &&
                !(cp>=0xd800 && cp<=0xdfff),"non-scalar UTF-8");
    }
}
class Cbor {
public:
    explicit Cbor(View b):c(b){}
    void map() {
        auto [major,n]=head();
        require(major==5,"application value must be a map");
        members(n,1);
        require(c.remaining.empty(),"trailing CBOR");
    }
private:
    std::pair<unsigned,std::uint64_t> head() {
        require(budget>0,"CBOR item budget"); --budget;
        auto lead=static_cast<unsigned>(c.uint(1));
        unsigned ai=lead&31,major=lead>>5;
        if(ai<24) return {major,ai};
        require(ai<=27,"indefinite or reserved CBOR");
        unsigned width=1u<<(ai-24);
        auto n=c.uint(width);
        require(n>=(width==1?24ULL:1ULL<<(8*(width/2))),"nonminimal CBOR argument");
        return {major,n};
    }
    void members(std::uint64_t n,unsigned depth) {
        require(n<=budget/2,"CBOR map budget");
        std::uint64_t prev{};
        for(std::uint64_t i=0;i<n;++i) {
            auto [major,key]=head();
            require(major==0 && key<=UINT32_MAX && (!i || key>prev),"unordered, duplicate or invalid field key");
            prev=key; value(depth);
        }
    }
    void value(unsigned depth) {
        require(depth<=12,"CBOR nesting limit");
        auto [major,n]=head();
        switch(major) {
        case 0: case 1: return;
        case 2: c.take(n); return;
        case 3: check_utf8(c.take(n)); return;
        case 4:
            require(n<=budget,"CBOR array budget");
            while(n--) value(depth+1);
            return;
        case 5: members(n,depth+1); return;
        case 7: require(n==20 || n==21 || n==22,"unsupported CBOR simple value"); return;
        default: throw Invalid("CBOR tags not supported");
        }
    }
    Cursor c;
    unsigned budget=4096;
};
void argument(Bytes& out,unsigned major,std::uint32_t n) {
    if(n<24) { out.push_back(static_cast<Byte>((major<<5)|n)); return; }
    unsigned width=n<=255?1:n<=65535?2:4;
    out.push_back(static_cast<Byte>((major<<5)|(width==1?24:width==2?25:26))); be(out,n,width);
}
void bounds(std::size_t limit) { require(limit>=6 && limit<=max_body,"invalid body limit"); }
void policy(const Policy& p) {
    bounds(p.body_limit);
    require(p.kinds.size()<=256 && p.extensions.size()<=256,"registry limit");
}
bool has(std::span<const std::uint16_t> list,std::uint16_t id) {
    return std::ranges::find(list,id)!=list.end();
}
void ext(const Extension& e,std::uint16_t prev,bool first,const Policy& p) {
    require(e.id<=0x7fff && (first || prev<e.id) && e.value.size()<=65535,"duplicate, unordered or invalid extension");
    require(!e.critical || has(p.extensions,e.id),"unknown critical extension");
}
void add_size(std::size_t& total,std::size_t n,std::size_t limit) {
    require(total<=limit && n<=limit-total,"frame length limit"); total+=n;
}
}
void validate_application_map(View v) {
    require(v.size()<=max_body,"CBOR exceeds byte limit");
    Cbor(v).map();
}
Bytes encode_opaque_fields(std::span<const Field> fields) {
    require(fields.size()<=2047,"too many fields");
    auto width=[](std::size_t n)->std::size_t { return n<24?1:n<=255?2:n<=65535?3:5; };
    auto total=width(fields.size());
    std::uint32_t prev{}; bool first=true;
    for(auto& f:fields) {
        require(first || f.key>prev,"field order"); first=false; prev=f.key;
        require(f.bytes.size()<=max_body,"field limit");
        add_size(total,width(f.key)+width(f.bytes.size())+f.bytes.size(),max_body);
    }
    Bytes out; out.reserve(total); argument(out,5,static_cast<std::uint32_t>(fields.size()));
    for(auto& f:fields) {
        argument(out,0,f.key); argument(out,2,static_cast<std::uint32_t>(f.bytes.size()));
        out.insert(out.end(),f.bytes.begin(),f.bytes.end());
    }
    return out;
}
Frame parse(View frame,const Policy& p) {
    policy(p); Cursor c(frame); auto size=c.uint(4);
    require(size==c.remaining.size() && size<=p.body_limit && size>=6,"invalid exact frame length");
    Frame out{};
    out.version=static_cast<std::uint16_t>(c.uint(2)); out.kind=static_cast<std::uint16_t>(c.uint(2));
    require(out.version==p.version && has(p.kinds,out.kind),"unsupported version or kind");
    out.count=static_cast<std::size_t>(c.uint(1));
    require(out.count<=max_extensions,"too many extensions");
    std::uint16_t prev{};
    for(std::size_t i=0;i<out.count;++i) {
        auto flags=c.uint(2);
        auto& e=out.extensions[i]; e.id=static_cast<std::uint16_t>(flags&0x7fff); e.critical=(flags>>15)!=0;
        e.value=c.take(c.uint(2)); ext(e,prev,i==0,p); prev=e.id;
    }
    validate_application_map(c.remaining); out.payload=c.remaining; return out;
}
Bytes encode(std::uint16_t kind,std::span<const Extension> extensions,View data,const Policy& p) {
    policy(p); require(has(p.kinds,kind) && extensions.size()<=max_extensions,"unsupported kind or extension count");
    std::size_t n=5; add_size(n,data.size(),p.body_limit);
    std::uint16_t prev{};
    for(std::size_t i=0;i<extensions.size();++i) {
        auto& e=extensions[i]; ext(e,prev,i==0,p); prev=e.id;
        add_size(n,4+e.value.size(),p.body_limit);
    }
    validate_application_map(data);
    Bytes out; out.reserve(n+4); be(out,n,4); be(out,p.version,2); be(out,kind,2); be(out,extensions.size(),1);
    for(auto& e:extensions) {
        be(out,e.id|(e.critical?0x8000:0),2); be(out,e.value.size(),2);
        out.insert(out.end(),e.value.begin(),e.value.end());
    }
    out.insert(out.end(),data.begin(),data.end()); return out;
}
Reader::Reader(std::size_t limit):limit_(limit) { bounds(limit); }
bool Reader::push(View chunk) {
    require(!failed_,"failed frame reader");
    try {
        if(buffer_.size()<4) {
            auto prefix=chunk.first(std::min(chunk.size(),4-buffer_.size()));
            buffer_.insert(buffer_.end(),prefix.begin(),prefix.end()); chunk=chunk.subspan(prefix.size());
            if(buffer_.size()<4) return false;
            auto n=Cursor(buffer_).uint(4);
            require(n>=6 && n<=limit_,"declared length outside bounds");
            expected_=static_cast<std::size_t>(n)+4;
        }
        require(chunk.size()<=expected_-buffer_.size(),"trailing stream data");
        auto wanted=buffer_.size()+chunk.size();
        if(wanted>buffer_.capacity()) buffer_.reserve(std::min(expected_,std::max(wanted,2*buffer_.size())));
        buffer_.insert(buffer_.end(),chunk.begin(),chunk.end());
        return buffer_.size()==expected_;
    } catch(...) { failed_=true; throw; }
}
View Reader::finish() const {
    require(!failed_ && expected_ && buffer_.size()==expected_,"incomplete stream frame");
    return buffer_;
}
}
