// No timing IPC on the measured path. The only debugger action in hit()
// is the entry breakpoint. Read the clock on both sides in the target.
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <unistd.h>

struct alignas(8) Node {
    unsigned char kind;
    unsigned flags:3;
    unsigned ready:5;
    unsigned id;
    Node *next;
};
typedef Node Port;
static_assert(sizeof(Port)==16 && offsetof(Port,id)==4);
Port tables[2][343];

extern "C" __attribute__((noinline,noclone)) void hit(Port *p, unsigned seed) {
    asm volatile("" : : "r"(p), "r"(seed) : "memory");
}

using Clock = std::chrono::steady_clock;
int main(int argc,char **argv) {
    if (argc!=4) return 1;
    const int count=std::atoi(argv[3]);
    if (count<2 || count>250) return 2;
    for (auto &ports:tables) {
        for (unsigned i=0;i<343;++i) {
            ports[i].id=i<2 ? (i==0 ? 37:42) : i;
            ports[i].ready=i<2 ? 4+i : i%3;
        }
    }
    auto *report=std::fopen(argv[2],"w");
    if (!report) return 3;
    long long durations[250]{};
    unsigned sequence=0;
    auto run=[&](const char *kind) {
        for(int i=0;i<count;++i) {
            auto *ports=tables[i%2];
            ports[0].id=37+i;
            unsigned seed=100+i*3;
            const auto start=Clock::now();
            hit(ports,seed);
            const auto finish=Clock::now();
            durations[i]=std::chrono::duration_cast<std::chrono::nanoseconds>(finish-start).count();
            // Separate hits and leave enough time for the debugger to re-arm.
            usleep(500);
        }
        std::fprintf(report,"%s %u",kind,sequence++);
        for(int i=0;i<count;++i) std::fprintf(report," %lld",durations[i]);
        std::fputc('\n',report);
        std::fflush(report);
    };
    run("bare");
    auto deadline=Clock::now()+std::chrono::seconds(30);
    while(Clock::now()<deadline) {
        if (unlink(argv[1])==0) {
            run("hit");
            deadline=Clock::now()+std::chrono::seconds(30);
        } else usleep(250);
    }
    std::fclose(report);
}
