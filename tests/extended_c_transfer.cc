// Link with extended_c.cc. These names, layouts and success conventions do
// not occur in the debugger's examples. The driver reveals only declarations.
#include <cstdint>

namespace plant {
struct Gauge {
    unsigned tick;
    short adjustment;
    unsigned enabled : 1;
    unsigned bank : 3;
};
}
plant::Gauge samples[97];
static_assert(sizeof(plant::Gauge) == 8);

namespace {
struct Setup {
    Setup() {
        for (unsigned i=0; i<97; ++i) {
            auto &s=samples[i];
            s.tick=(17*i+3)%181;
            s.adjustment=static_cast<short>(int((19*i+1)%73)-36);
            s.enabled=i%4!=1;
            s.bank=(5*i+2)%8;
        }
    }
} setup;
}

extern unsigned calls;
extern uintptr_t last_pointer;
extern "C" unsigned start_async(unsigned *);
extern "C" unsigned wait_for_completion();

struct Calibration {
    int bias;
    unsigned short gain, channel;
};
extern "C" int sample_curve(const Calibration *p, int *values, unsigned capacity) {
    ++calls;
    last_pointer=reinterpret_cast<uintptr_t>(values);
    if (!p || !values || capacity!=4 || p->bias!=-29 || p->gain!=7 || p->channel!=13) return -3;
    const int delta=p->gain*p->channel;
    values[0]=p->bias+delta;
    values[1]=p->bias-delta;
    values[2]=p->bias+p->channel;
    return 3;
}

extern "C" int book_counter(unsigned *slot) {
    return start_async(slot) ? 0 : -10;
}
extern "C" int collect_counter() {
    return wait_for_completion() ? 0 : -11;
}
