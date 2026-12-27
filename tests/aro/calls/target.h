// Included only by the live-call fixture. No mapping or pointer translation
// code in the target. The async protocol is entirely between target threads.
#include <atomic>
#include <thread>
#include <poll.h>
#include <unistd.h>

static std::atomic<unsigned> beats{0};
static std::atomic<bool> done{false};
static std::atomic<unsigned *> queued{nullptr};
static std::atomic<bool> run_job{false};
extern "C" char __executable_start[];
unsigned target_word = 91;

extern "C" __attribute__((noinline)) unsigned adjust(unsigned *p) {
    *p += 5;
    unsigned start = beats.load();
    if (write(1, "E", 1) != 1) return 0;
    pollfd gate = {0, POLLIN, 0};
    char cmd = 0;
    if (poll(&gate, 1, 5000) != 1 || read(0, &cmd, 1) != 1 || cmd != '+' || beats.load() == start) return 0;
    *p += 3;
    ++ports[0].id;
    return 7;
}

extern "C" __attribute__((noinline)) unsigned start_async(unsigned *p) {
    unsigned *empty = nullptr;
    return queued.compare_exchange_strong(empty, p) ? 1 : 0;
}

extern "C" __attribute__((noinline)) unsigned wait_for_completion() {
    // Deliberately schedule the write only after start_async has returned.
    // The VM cannot accidentally observe a result produced synchronously.
    if (!queued.load()) return 0;
    run_job.store(true);
    while (queued.load()) usleep(500);
    return 1;
}

static int run_calls(unsigned sum) {
    std::thread worker([] {
        while (!done.load()) {
            ++beats;
            if (run_job.exchange(false)) {
                unsigned *p = queued.load();
                usleep(12000);
                *p += 8;
                queued.store(nullptr);
            }
            usleep(1000);
        }
    });
    std::printf("%p %zu %u %p %p %p %p %p\n", (void*)ports, sizeof ports, sum,
                (void*)adjust, (void*)start_async, (void*)wait_for_completion,
                (void*)__executable_start, (void*)&target_word);
    std::fflush(stdout);
    char cmd;
    while (read(0, &cmd, 1) == 1) {
        if (cmd != '?' || write(1, "P", 1) != 1) break;
    }
    done.store(true);
    worker.join();
    return 0;
}
