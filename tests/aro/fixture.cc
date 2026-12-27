#include <cstddef>
#include <cstdio>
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
typedef demo::Node Port;
struct __attribute__((packed, aligned(2))) Packet {
    char tag;
    unsigned id;
    Port *port;
};
struct Unused { double x; };
Port ports[343] = {{1, 2, 4, 37, &ports[1]}, {2, 3, 5, 42, nullptr}};
Packet packet = {'P', 123, ports};
Unused unrelated;
std::vector<int> ids;
#ifdef ARO_CALLS
#include "calls/target.h"
#endif
int main(int argc, char **) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 343; ++i) {
        if (i > 1) {
            ports[i].ready = i % 3;
            ports[i].id = i;
        }
        if (ports[i].ready) sum += ports[i].id;
    }
#ifdef ARO_CALLS
    return run_calls(sum);
#endif
    // The pipeline benchmark owns the stdin pipe. Never send the data to it.
    if (argc > 1) {
        std::printf("%p %zu %u\n", (void*)ports, sizeof ports, sum);
        std::fflush(stdout);
        while (std::getchar() != EOF) {
            // Change a qualifying element between executions to catch stale caches.
            ++ports[0].id;
            std::printf("%u\n", ++sum);
            std::fflush(stdout);
        }
        return 0;
    }
    std::printf("%zu %zu %zu %zu %zu %zu %zu %zu %p %p %u %u\n", sizeof(Port), alignof(Port),
        offsetof(Port, id), sizeof(Packet), alignof(Packet), offsetof(Packet, id),
        sizeof(ids), alignof(decltype(ids)), (void*)ports, (void*)&packet,
        packet.id + packet.port->next->id + ports[0].ready, sum);
    std::fwrite(ports, sizeof ports, 1, stdout);
    std::fwrite(&packet, sizeof packet, 1, stdout);
}
