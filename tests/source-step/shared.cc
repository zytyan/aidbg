#include <pthread.h>
#include <atomic>
#include <unistd.h>

static pthread_barrier_t start;
static std::atomic<int> count;

__attribute__((noinline)) static void nested() {
    pthread_barrier_wait(&start);
    try {
        throw 42;
    } catch (int) {
        throw;
    }
}

static void *worker(void *) {
    try {
        nested();
    } catch (int n) {
        if (n == 42) count++;
    }
    return nullptr;
}

int main() {
    alarm(8);
    pthread_t threads[4];
    pthread_barrier_init(&start, nullptr, 4);
    for (auto &t : threads) pthread_create(&t, nullptr, worker, nullptr);
    for (auto t : threads) pthread_join(t, nullptr);
    return count == 4 ? 0 : 1;
}
