// Disposable live target for the C VM, native ABI and entry probe regressions.
// Each command acknowledges work done by the application, including after detach.
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <thread>
#include <vector>

namespace demo {
struct alignas(8) Node {
    unsigned char kind;
    unsigned flags : 3;
    unsigned ready : 5;
    unsigned id;
    Node *next;
};
}
using Port = demo::Node;
Port ports[343];
struct __attribute__((packed, aligned(2))) Packet {
    char tag;
    unsigned id;
    Port *port;
} packet{'P', 123, ports};
enum ConnectionState { conn_open, conn_closed };
struct Connection { ConnectionState state; } last_conn{conn_closed};
Connection *current_conn = &last_conn;
std::vector<int> ids;
struct OptIf { unsigned package_type, panel_port, lane_bit_map; };
struct Mixed { unsigned id; volatile unsigned flag; } mixed[343];
struct WideRow { char pad[248]; unsigned id, extra; } wide_rows[343];

static std::atomic<unsigned> beats{0};
static std::atomic<long long> max_gap_us{0};
static std::atomic<bool> done{false};
static std::atomic<unsigned *> queued{nullptr};
static std::atomic<bool> run_job{false};
static uintptr_t low, high;
static volatile sig_atomic_t handled;
static unsigned *retained;
static int mode;
static char *original;
static char *str_page;
static size_t page_size;
static std::atomic<int> transient_tid{0};
unsigned target_word = 91, calls = 0;
volatile unsigned heartbeat = 0;
volatile unsigned completed_checks = 0;
volatile unsigned status_words[47] = {40, 1, 1};
uintptr_t last_pointer = 0;
extern "C" char __executable_start[];

#define API extern "C" __attribute__((noinline,used))
API void on_signal(int) { handled = 1; }
API void check_site(Port *item, unsigned sequence) {
    asm volatile("" :: "r"(item), "r"(sequence) : "memory");
}
API unsigned dispatch_check(Port *item, unsigned sequence) {
    volatile unsigned caller_key=item->id+5;
    check_site(item,sequence);
    return caller_key;
}
API unsigned recursive_check(unsigned depth) {
    if (!depth) return 39;
    volatile unsigned prev = recursive_check(depth-1);
    return prev+1;
}
API unsigned delayed_check() {
    usleep(300000);
    return 42;
}
API int on_stack(int a, int b, int c, int d, int e, int f,
                 int g, int h, int i, int j, int k, int l) {
    uintptr_t here = (uintptr_t)__builtin_frame_address(0);
    if (here < low || here >= high || (here & 15)) return -1;
    ++calls;
    return a + b*2 + c*3 + d*4 + e*5 + f*6 + g*7 + h*8 + i*9 + j*10 + k*11 + l*12;
}
API double mix_fp(double a, float b, double c, float d, double e, double f,
                  double g, double h, double i, double j) {
    return a+b+c+d+e+f+g+h+i+j;
}
API unsigned record_count() { return ++calls; }
API int running_tid() { return (int)syscall(SYS_gettid); }

// Two resolvers with different lifecycles. Calling either resolver as an
// ordinary function would return an address instead of the expected value.
#if defined(__GLIBC__) && defined(__ELF__)
API int chosen_sum(int x) {return x+17;}
API int chosen_unused(int x) {return x-5;}
API auto resolve_sum() -> int (*)(int) {return chosen_sum;}
API auto resolve_unused() -> int (*)(int) {return chosen_unused;}
extern "C" int fixture_sum(int) __attribute__((ifunc("resolve_sum")));
extern "C" int fixture_unused(int) __attribute__((ifunc("resolve_unused")));
#endif

// Two live frames of the same function. Keep all the variables observable
// at every instruction in the loop without stopping in a library function.
struct MeterRow {
    int amount;
    unsigned lane : 3;
};
static std::atomic<int> meter_tids[2];
static bool meters_active;
API void poll_meter(unsigned slot) {
    short meter_loss = short(-7 - int(slot));
    int meter_bins[2][2] = {{1,2},{3,int(8+slot)}};
    MeterRow meter_row{int(28+slot), 4+slot};
    Port *meter_port=&ports[1+slot];
    char meter_code[3] = {'A', char('0'+slot), 0};
    meter_tids[slot] = running_tid();
    while (__atomic_load_n(&meters_active, __ATOMIC_RELAXED)) {
        asm volatile("" : : "m"(meter_loss), "m"(meter_bins), "m"(meter_row),
                      "m"(meter_port), "m"(meter_code) : "memory");
    }
}
API char *page_end_string() { return str_page + page_size - 2; }
API int change_permission(void *word) {
    uintptr_t base=(uintptr_t)word & ~(uintptr_t)(page_size-1);
    return mprotect((void*)base,page_size,PROT_READ);
}
API int finish_transient() {
    // Only the dedicated fixture thread may end here. No signal or exit_group.
    if (running_tid()==transient_tid.load()) syscall(SYS_exit,0);
    return -1;
}
API int tiny_fault() { return *(volatile int *)(uintptr_t)handled; }
API int child_status() {
    int status = 0;
    int pid = fork();
    if (pid == 0) _exit(23);
    return pid > 0 && waitpid(pid,&status,0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
API unsigned add_to(unsigned *p, unsigned n) {
    last_pointer = (uintptr_t)p;
    ++calls;
    return *p += n;
}
struct PortLimits { unsigned max; };
API int read_limits(unsigned id, PortLimits *out) {
    ++calls;
    if (id != 42) return -1;
    out->max = 4;
    return 0;
}
API unsigned start_async(unsigned *p) {
    unsigned *empty = nullptr;
    ++calls;
    last_pointer = (uintptr_t)p;
    return queued.compare_exchange_strong(empty,p) ? 1 : 0;
}
API unsigned wait_for_completion() {
    if (!queued.load()) return 0;
    ++calls;
    run_job.store(true);
    while (queued.load()) usleep(500);
    return 1;
}
API int slow(unsigned ms) {
    ++calls;
    unsigned first = beats.load();
    usleep(ms*1000);
    return beats.load() > first ? 42 : -1;
}
API int bump_port() {
    ++calls;
    return ++ports[0].id;
}
API int drv_cbb_get_optical_board_cfg_xml_filename(char *out, unsigned length) {
    ++calls;
    last_pointer = (uintptr_t)out;
    if (mode == 2 || length != 64) return -3;
    if (mode == 1) std::memset(out, 'x', length);
    else std::strcpy(out, "optics.xml");
    return 0;
}
API int drv_opt_get_present_status(unsigned key, const OptIf *port, unsigned *present) {
    ++calls;
    last_pointer = (uintptr_t)present;
    if (mode == 2 || key != 0x01ffffu || port->package_type != 15 ||
        port->panel_port != 1 || port->lane_bit_map != 0xffffffffu) return 131074;
    *present = 1;
    return 0;
}
API Port *find_port(unsigned n) { return n < 343 ? ports + n : nullptr; }
API int take_literal(const char *s) {
    last_pointer = (uintptr_t)s;
    return std::strcmp(s, "aidbg") == 0;
}
API void retain(unsigned *p) { retained = p; }
API unsigned use_retained() { return retained ? ++*retained : 0; }
API int start_heap() {
    original = (char*)std::malloc(8);
    if (!original) return -1;
    std::strcpy(original,"heap");
    return 0;
}
API char *read_heap() { return original; }
API void end_heap() { std::free(original); original = nullptr; }
API void ready() { asm volatile("" ::: "memory"); }

// Mark the two assembly entries as executable function symbols so the
// C probe resolver can verify them just like a regular entry.
asm(".type canary_site,%function\n.type low_stack_site,%function\n");

// The probe is at a real leaf instruction. Do not add a call
// between initializing the canaries and reading them back.
API int canaries() {
#if defined(__x86_64__)
    unsigned ok;
    asm volatile(
        "mov $0x5733, %%eax; mov $16, %%ecx; lea -128(%%rsp), %%rdi; rep stosq\n"
        ".globl canary_site\ncanary_site: nop\n"
        "mov $16, %%ecx; lea -128(%%rsp), %%rdi; repe scasq; sete %%al; movzbl %%al, %%eax"
        : "=a"(ok) : : "rcx", "rdi", "cc", "memory");
    return (int)ok;
#else
    volatile uint64_t bytes[16];
    for (int i=0; i<16; ++i) bytes[i]=0x5733;
    asm volatile(".globl canary_site\ncanary_site: nop" ::: "memory");
    for (int i=0; i<16; ++i) if (bytes[i]!=0x5733) return 0;
    return 1;
#endif
}

// A known-empty stack at the stop, with an inaccessible page below it.
// No native function can safely start here. No C code runs on this stack.
extern "C" void stack_limit_site(void *);
#if defined(__x86_64__)
asm(".text\n.globl stack_limit_site\nstack_limit_site:\n"
    "mov %rsp,%r11\nmov %rdi,%rsp\n.globl low_stack_site\nlow_stack_site: nop\n"
    "mov %r11,%rsp\nret\n");
#else
asm(".text\n.balign 4\n.globl stack_limit_site\nstack_limit_site:\n"
    "mov x9,sp\nmov sp,x0\n.globl low_stack_site\nlow_stack_site: nop\n"
    "mov sp,x9\nret\n");
#endif

#ifdef AIDBG_TEST_OPERATIONS
extern "C" void run_operations(char, unsigned);
#endif

int main(int argc, char **argv) {
#if defined(__GLIBC__) && defined(__ELF__)
    if (fixture_sum(25)!=42) return 71;
    // Some AArch64 libcs have no internal IRELATIVE slot for memcpy.
    // Bind our import normally so the debugger has a real loader choice.
    auto *volatile copy=&std::memcpy;
    char result[4];
    if (copy(result,"abc",sizeof result)!=result || result[1]!='b') return 72;
#endif
    const rlimit limit{0,0};
    setrlimit(RLIMIT_CORE,&limit);
    if (argc > 1) prctl(PR_SET_PTRACER, std::atoi(argv[1]), 0,0,0);
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1,&sa,nullptr);
    pthread_attr_t attr;
    void *base;
    size_t bytes;
    if (pthread_getattr_np(pthread_self(),&attr) || pthread_attr_getstack(&attr,&base,&bytes)) return 3;
    low = (uintptr_t)base;
    high = low+bytes;
    pthread_attr_destroy(&attr);
    page_size=(size_t)sysconf(_SC_PAGESIZE);
    str_page=(char*)mmap(nullptr,2*page_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (str_page==MAP_FAILED || mprotect(str_page,page_size,PROT_READ|PROT_WRITE)) return 4;
    str_page[page_size-2]='X';
    for (unsigned i=0;i<343;++i) {
        ports[i].ready = i < 2 ? i+4 : i%3;
        ports[i].id = i==0 ? 37 : i==1 ? 42 : i;
        ports[i].next = (i<342 ? ports+i+1 : nullptr);
        mixed[i] = {ports[i].id, ports[i].ready};
        wide_rows[i].id = i;
    }
    ready();
    std::thread worker([] {
        using namespace std::chrono;
        auto last=steady_clock::now();
        while (!done.load()) {
            auto now=steady_clock::now();
            auto gap=duration_cast<microseconds>(now-last).count();
            last=now;
            if (gap>max_gap_us.load()) max_gap_us=gap;
            heartbeat = ++beats;
            if (run_job.exchange(false)) {
                unsigned *p=queued.load();
                usleep(12000);
                *p += 8;
                queued.store(nullptr);
            }
            usleep(1000);
        }
    });
    std::setbuf(stdout,nullptr);
    std::printf("ready %p %p %p %zu\n",(void*)ports,(void*)&target_word,(void*)__executable_start,sizeof(ports));
    unsigned sequence=0;
    std::thread transient;
    std::thread meters[2];
    char cmd;
    while (read(0,&cmd,1)==1 && cmd!='q') {
        if (cmd=='g') {
            std::printf("%lld\n",max_gap_us.exchange(0));
            continue;
        }
        if (cmd>='0' && cmd<='2') mode=cmd-'0';
        if (cmd=='D') {
            std::puts("sleeping");
            usleep(700000);
        }
#ifdef AIDBG_TEST_OPERATIONS
        run_operations(cmd,sequence);
#endif
        if (cmd=='h') {
            check_site(&ports[sequence%343],sequence);
            completed_checks = ++sequence;
        }
        if (cmd=='k') {
            completed_checks = dispatch_check(&ports[0],sequence);
        }
        if (cmd=='r') completed_checks=recursive_check(3);
        if (cmd=='d') completed_checks=delayed_check();
        if (cmd=='u') {
            handled=0;
            raise(SIGUSR1);
            completed_checks=handled;
        }
        if (cmd=='y') completed_checks=running_tid();
        if (cmd=='o') {
            int fd=(int)syscall(SYS_openat,AT_FDCWD,"/dev/null",O_RDONLY,0);
            if (fd<0 || close(fd)) _exit(18);
        }
        if (cmd=='U') raise(SIGUSR2);
        if (cmd=='B' || cmd=='H') {
            // These threads are created after the observer is armed. Force a
            // close race without depending on the order of Linux TIDs.
            unsigned total=cmd=='B' ? 2 : 5;
            std::atomic<unsigned> arrived{0};
            std::vector<std::thread> senders;
            for(unsigned i=1; i<=total; ++i) {
                senders.emplace_back([i,total,&arrived] {
                    ++arrived;
                    while(arrived.load()<total) std::this_thread::yield();
                    check_site(&ports[i],i);
                });
            }
            for(auto &sender:senders) sender.join();
        }
        if (cmd=='+') ++ports[0].id;
        if (cmd=='z' && !canaries()) _exit(17);
        if (cmd=='l') {
            transient=std::thread([]{
                transient_tid=running_tid();
                while (transient_tid.load()) usleep(2000);
            });
            while (!transient_tid.load()) usleep(100);
            std::printf("%d\n",transient_tid.load());
            continue;
        }
        if (cmd=='j' && transient.joinable()) {
            transient_tid=0;
            transient.join();
        }
        if (cmd=='P') {
            __atomic_store_n(&meters_active, true, __ATOMIC_RELAXED);
            for (unsigned i=0; i<2; ++i) {
                meter_tids[i]=0;
                meters[i]=std::thread(poll_meter,i);
            }
            while (!meter_tids[0].load() || !meter_tids[1].load()) usleep(100);
            std::printf("%d %d\n",meter_tids[0].load(),meter_tids[1].load());
            continue;
        }
        if (cmd=='J') {
            __atomic_store_n(&meters_active, false, __ATOMIC_RELAXED);
            for (auto &meter : meters) if (meter.joinable()) meter.join();
        }
        if (cmd=='s') {
            size_t page=(size_t)sysconf(_SC_PAGESIZE);
            char *addr=(char*)mmap(nullptr,2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            if (addr==MAP_FAILED || mprotect(addr+page,page,PROT_READ|PROT_WRITE)) _exit(18);
            stack_limit_site(addr+page);
            if (munmap(addr,2*page)) _exit(19);
        }
        if (cmd=='f') {
            int status;
            int child = fork();
            if (child==0) {
                FILE *maps = std::fopen("/proc/self/maps","r");
                char line[512];
                if (!maps) _exit(2);
                while (std::fgets(line,sizeof line,maps)) if (std::strstr(line,"/dev/shm/aidbg-c-") || std::strstr(line,"memfd:aidbg-c")) _exit(3);
                _exit(0);
            }
            if (child < 0 || waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)) _exit(9);
        }
        std::printf("%u %u %u %u %u %lu\n",sequence,beats.load(),calls,target_word,(unsigned)handled,(unsigned long)last_pointer);
    }
    done.store(true);
    worker.join();
    transient_tid=0;
    if (transient.joinable()) transient.join();
    __atomic_store_n(&meters_active, false, __ATOMIC_RELAXED);
    for (auto &meter : meters) if (meter.joinable()) meter.join();
    munmap(str_page,2*page_size);
    return 0;
}
