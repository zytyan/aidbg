// Extra translation unit linked with tests/extended_c.cc for this experiment.
// All service state is synthetic. Only declarations and the actual decision
// functions between the markers below are sent to the model.
#include <cstdio>
#include <atomic>

#define API extern "C" __attribute__((noinline,used))
extern "C" unsigned start_async(unsigned *);
extern "C" unsigned wait_for_completion();

// Synthetic symbols used by the two C help pages.
struct Sensor { int reading; unsigned valid; };
Sensor sensors[16]={{32,1},{999,0},{-8,1},{7,1}};
API void accept_sample(Sensor *item,unsigned seq) {
    asm volatile("" :: "r"(item),"r"(seq) : "memory");
}
API int read_status(unsigned k,unsigned *out) {
    if (!out || k!=3) return -1;
    *out=61;
    return 0;
}
struct Config { unsigned id; int shift; };
API int format_config(const Config *cfg,char *out,unsigned n) {
    if (!cfg || !out || n<16) return -1;
    std::snprintf(out,n,"Ch%u/%d",cfg->id,cfg->shift);
    return 0;
}
API int begin_job(unsigned *p) { return start_async(p); }
API int join_job() { return wait_for_completion(); }

// BEGIN table
struct Circuit {
    unsigned rack;
    unsigned active : 1;
    unsigned scale : 3;
    int raw;
};
struct Limit { int zero, upper; };
extern Circuit lines[73];
extern Limit racks[7];

int alarm(const Circuit &line) {
    if (!line.active) return 0;
    const Limit &l = racks[line.rack];
    return (line.raw - l.zero) * (1 << line.scale) > l.upper;
}
// END table
Circuit lines[73];
Limit racks[7];

// BEGIN trim
struct Channel { unsigned number; int adc; };
extern Channel channels[11];
struct Factory { int bias; unsigned factor; };
extern "C" int factory_read(unsigned number, Factory *out);
int display(const Channel &chan) {
    Factory f{};
    if (factory_read(chan.number,&f) != 0) return -999;
    return (chan.adc + f.bias) * (int)f.factor;
}
// END trim
Channel channels[11];
API int factory_read(unsigned number, Factory *out) {
    if (!out || number<10 || number>99) return -4;
    *out = {number==64 ? -57 : -2, number==64 ? 3u : 1u};
    return 0;
}

struct Parcel;
struct Order;
API int admit(const Parcel *,unsigned);
API int decide(unsigned,unsigned);
API int quote(const Order *,int);

// BEGIN ingress
struct Parcel { unsigned key, zone; int size; };
extern "C" int admit(const Parcel *pkt, unsigned lane) {
    if (pkt->size < 0) return -1;
    if (pkt->zone != lane) return -2;
    return 0;
}
// END ingress
// BEGIN cadence
extern "C" int decide(unsigned group, unsigned tag) {
    return group != 13 || (tag & 7) != 6;
}
// END cadence
// BEGIN tariff
struct Order { unsigned shop, units; };
struct Tariff { int rate, bonus; };
extern "C" int current_tariff(unsigned shop, Tariff *out);
extern "C" int quote(const Order *order, int claimed) {
    Tariff t{};
    if (current_tariff(order->shop,&t) != 0) return -1;
    int due = t.rate * (int)order->units - t.bonus;
    return claimed == due ? 0 : -2;
}
// END tariff
API int current_tariff(unsigned shop,Tariff *out) {
    if (!out || shop>50) return -3;
    *out=shop==27 ? Tariff{13,9} : Tariff{6,0};
    return 0;
}

static struct Init {
    Init() {
        for (int i=0;i<7;i++) racks[i]={2*i+1,80+i};
        for (unsigned i=0;i<73;i++) lines[i]={i%7,i%3!=0,i%4,(int)i%10};
        lines[12]={2,0,3,103}; // An inactive outlier.
        lines[59]={5,1,2,33};
        for (unsigned i=0;i<11;i++) channels[i]={10+i*9,32+(int)i};
    }
} init;

volatile int witness;
API int intake(unsigned n) {
    Parcel packet{911,3,8};
    if (n%5==2) packet={731,7,32};
    // The public API accepts the full packet even if the C++ optimizer can
    // see that admit() itself never uses key. Keep real bytes for observers.
    asm volatile("" :: "m"(packet) : "memory");
    return admit(&packet,3);
}
API int producer(unsigned n) {
    if (n%3==0) return decide(4,14);
    unsigned seq[]={81,42,94,77};
    return decide(13,seq[(n-n/3-1)%4]);
}
API int checkout(unsigned n) {
    Order order=n%4==2 ? Order{27,11} : Order{10,2};
    asm volatile("" :: "m"(order) : "memory");
    return quote(&order,order.shop==27 ? 143 : 12);
}
extern "C" void run_operations(char cmd,unsigned sequence) {
    if (cmd=='h') accept_sample(&sensors[sequence%4],sequence);
    if (cmd!='?' && cmd!='h') return;
    static unsigned n;
    witness=intake(n);
    witness=producer(n);
    witness=checkout(n);
    ++n;
}
