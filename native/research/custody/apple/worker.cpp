// RES only. Operate on a throwaway private Keychain with an explicit reference.
#include "sealed/crypto.hpp"
#include <algorithm>
#include <array>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__) && !defined(SEALED_PUBLIC_MODEL)
#include <Security/Security.h>
#elif !defined(SEALED_PUBLIC_MODEL)
#error The Apple provider requires macOS.
#endif

namespace {
namespace fs = std::filesystem;
using namespace sealed::crypto;
constexpr std::size_t row_size = 1+12+32+16;
using Row = std::array<Byte,row_size>;

void require(bool ok, const char *label) {
    if (!ok) throw std::runtime_error(label);
}

template<std::size_t N>
std::array<Byte,N> read_fixed(const char *path) {
    require(fs::is_regular_file(fs::symlink_status(path)) && fs::file_size(path)==N, "invalid fixture size");
    std::array<Byte,N> bytes{};
    std::ifstream in(path,std::ios::binary);
    require(bool(in.read(reinterpret_cast<char*>(bytes.data()),N)), "read");
    return bytes;
}

void save(const char *path, View bytes) {
    require(!fs::exists(fs::symlink_status(path)), "unexpected existing file");
    std::ofstream out(path,std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
    out.close();
    require(bool(out), "write");
}

#ifdef SEALED_PUBLIC_MODEL
// No Keychain API or stored key. Only the generation marker persists.
// Public synthetic keys are deterministic and provide no protection.
struct Anchor {
    explicit Anchor(bool create) {
        if (create) { require(!fs::exists("marker"),"model not fresh"); return; }
        const auto n=read_fixed<1>("marker")[0];
        require(n==1 || n==2,"invalid model generation");
        current.writable()[0]=n;
        std::fill_n(current.writable().begin()+1,32,n);
    }
    Secret current{33};
    void publish(View value, bool first) {
        require(first == !fs::exists("marker"),"unexpected model state");
        save("advance",value.first(1));
        fs::rename("advance","marker");
    }
    void erase() { require(fs::remove("marker"),"model deletion"); }
};
#else
void check(OSStatus status, const char* operation) {
    if (status!=errSecSuccess) throw std::runtime_error(std::string(operation)+" OSStatus "+std::to_string(status));
}
constexpr char service[]="dev.sealed.res.synthetic-rotation";
constexpr char account[]="generated-fixture";
struct Anchor {
    SecKeychainRef store=nullptr;
    SecKeychainItemRef item=nullptr;
    Secret current{33};

    explicit Anchor(bool create) {
        check(SecKeychainSetUserInteractionAllowed(false),"disable prompts in worker");
        Secret password(32);
        require(bool(std::cin.read(reinterpret_cast<char*>(password.writable().data()),32)),"missing synthetic unlock input");
        const auto path=fs::current_path()/"fixture.keychain";
        if (create) {
            require(!fs::exists(path) && !fs::exists(path.string()+"-db"),"existing keychain");
            check(SecKeychainCreate(path.c_str(),32,password.view().data(),false,nullptr,&store),"create");
        } else {
            check(SecKeychainOpen(path.c_str(),&store),"open");
        }
        require(store!=nullptr,"missing private keychain");
        // Force a fresh unlock even if the system service retained its handle.
        if (!create) check(SecKeychainLock(store),"lock");
        check(SecKeychainUnlock(store,32,password.view().data(),true),"unlock");
        if (create) return;
        UInt32 size=0;
        void* bytes=nullptr;
        check(SecKeychainFindGenericPassword(store,sizeof(service)-1,service,sizeof(account)-1,account,
              &size,&bytes,&item),"read private item");
        const bool valid=bytes && size==33 && item;
        if (valid) std::copy_n(static_cast<const Byte*>(bytes),33,current.writable().begin());
        check(SecKeychainItemFreeContent(nullptr,bytes),"free private item");
        require(valid && (current.view()[0]==1 || current.view()[0]==2),"invalid keychain state");
    }
    void publish(View value, bool first) {
        if(first) check(SecKeychainAddGenericPassword(store,sizeof(service)-1,service,sizeof(account)-1,
             account,33,value.data(),&item),"add private item");
        else check(SecKeychainItemModifyAttributesAndData(item,nullptr,33,value.data()),"replace private item");
    }
    void erase() {
        check(SecKeychainItemDelete(item),"delete private item");
        require(SecKeychainFindGenericPassword(store,sizeof(service)-1,service,sizeof(account)-1,
              account,nullptr,nullptr,nullptr)==errSecItemNotFound,"item still present");
        check(SecKeychainLock(store),"final lock");
    }
    ~Anchor() {
        if (item) CFRelease(item);
        if (store) CFRelease(store);
    }
};
#endif

void write_row(const char* path, View key, Byte generation) {
    Row row{};
    row[0]=generation;
    const auto nonce=random_secret(12);
    std::copy_n(nonce.view().begin(),12,row.begin()+1);
    std::array<Byte,32> synthetic{};
    synthetic.fill(generation);
    const auto sealed=seal(key,nonce.view(),View(row).first(1),synthetic);
    require(sealed.ciphertext.size()==32,"seal size");
    std::copy_n(sealed.ciphertext.begin(),32,row.begin()+13);
    std::copy_n(sealed.tag.begin(),16,row.begin()+45);
    save(path,row);
}
bool open_row(const char* path, View anchor) {
    const auto row=read_fixed<row_size>(path);
    if (anchor[0]!=row[0]) return false;
    const auto data=View(row);
    const auto plain=open(anchor.subspan(1),data.subspan(1,12),data.first(1),data.subspan(13,32),data.last(16));
    std::array<Byte,32> synthetic{};
    synthetic.fill(anchor[0]);
    require(ct_equal(plain.view(),synthetic),"synthetic content mismatch");
    return true;
}
} // namespace

int main(int argc, char** argv) try {
    require(argc==2,"single operation required");
    const std::string_view op=argv[1];
    const auto root=fs::current_path();
    struct stat info{};
    require(root.parent_path()==fs::canonical("/tmp") &&
            root.filename().string().starts_with("sealed-kc-") &&
            stat(".",&info)==0 && info.st_uid==geteuid() && (info.st_mode&0777)==0700,"need private fixture directory");
    require(op=="create" || op=="stage" || op=="rotate" || op=="first" ||
            op=="second" || op=="pending" || op=="cleanup","invalid operation");
    Anchor anchor(op=="create");
    if(op=="cleanup"){anchor.erase();return 0;}
    if(op=="first" || op=="second" || op=="pending")
        return open_row(argv[1],anchor.current.view()) ? 0 : 41;
    const bool first=op=="create";
    if(!first)require(anchor.current.view()[0]==1 && open_row("first",anchor.current.view()),"previous state");
    auto next=random_secret(33);
    next.writable()[0]=first ? 1 : 2;
#ifdef SEALED_PUBLIC_MODEL
    std::fill_n(next.writable().begin()+1,32,next.view()[0]);
#endif
    write_row(first?"first":op=="stage"?"pending":"second",next.view().subspan(1),next.view()[0]);
    if(op!="stage")anchor.publish(next.view(),first);
    std::cout<<"checkpoint "<<op<<std::endl;
    std::raise(SIGKILL);
    return 2;
} catch(const std::exception& e) {
    std::cerr<<"custody trial failed: "<<e.what()<<'\n';
    return 1;
}
