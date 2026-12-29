#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <dlfcn.h>
#ifdef __GLIBC__
#include <link.h>
#endif
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>
#include "session_connections.h"

enum fixture_state fixture_initial_state = conn_listening;
enum { fixture_repeated=7, fixture_ambiguous=2 } fixture_second_enum;
int fixture_states[] = {conn_listening,conn_bad,conn_closed};

fixture_conn **fixture_connections;
struct fixture_conflict { struct fixture_queue *queue; int value; };
struct fixture_conflict partial_conflict;

struct Node {
    struct Node *next;
    int32_t value;
};

struct Packet {
    uint32_t length;
    union {
        uint32_t word;
        uint8_t octets[4];
    } payload;
    struct Node *node;
    uint16_t tail[3];
    unsigned flag : 3;
};

struct Header {
    uint32_t type;
    uint32_t length;
    void *data;
};

static uint32_t context_data[2] = {1, 2};
struct FlexibleRecord { unsigned count; unsigned data[]; };
struct FlexibleRecord flexible_record = {7};
long double extended_number = 1.0L;
wchar_t wide_character = 0x03bb;
_Atomic unsigned atomic_counter = 19;
struct Header global_context = {42, 2, context_data};

struct Buffer {
    uint32_t length;
    uint16_t flags;
    uint8_t tag[8];
    struct Buffer *next;
    uint8_t *data;
};
static uint8_t sample_bytes[] = {123, 45};
struct Buffer sample_buffer = {2, 1, {65}, NULL, sample_bytes};

struct Node nodes[] = {{&nodes[1], 12}, {NULL, 29}};
struct Packet packet = {3, {.word = 0x12345678}, nodes, {4, 9, 15}, 5};
const uint64_t fixture_wide = UINT64_MAX;
volatile int duplicate_global = 2;
struct LookupFixtureType { int first; int second; };
volatile struct LookupFixtureType fixture_lookup_type;
volatile uint32_t watched = 33;
volatile uint32_t watched_copy;
volatile sig_atomic_t signal_count;

struct Spec03Packet {
    uint32_t ack : 1;
    uint32_t req : 4;
    uint32_t : 3;
    uint8_t unused[3];
    union {
        uint32_t ipv4;
        uint8_t ipv6[16];
    };
    uint32_t type;
    _Alignas(16) void *ptr;
};

#pragma pack(push, 1)
struct Spec03Packed {
    uint8_t kind;
    _Alignas(16) uint32_t length;
};
struct Spec03ZeroWidth {
    char a;
    unsigned field : 30;
    unsigned : 0;
    char b;
};
#pragma pack(push, 2)
struct Spec03Pair { char a; _Alignas(uint64_t) uint32_t b; };
#pragma pack(pop)
struct Spec03Restored { char a; uint64_t b; };
#pragma pack(pop)

struct Spec03Unnamed {
    char a;
    unsigned : 31;
    char b;
};

union Spec03ZeroWidthUnion {
    unsigned : 0;
    char a;
};

__attribute__((used, noinline))
unsigned Spec03Packet_function(void)
{
    return sizeof(struct Spec03Packet);
}

struct Spec03Packet spec03_packet = {.ack = 1, .req = 13, .ipv4 = 0x12345678, .type = 1};
const uint32_t spec03_layout[] = {
    sizeof(struct Spec03Packet), _Alignof(struct Spec03Packet),
    offsetof(struct Spec03Packet, unused), offsetof(struct Spec03Packet, ipv4),
    offsetof(struct Spec03Packet, type), offsetof(struct Spec03Packet, ptr),
    sizeof(struct Spec03Packed), _Alignof(struct Spec03Packed), offsetof(struct Spec03Packed, length),
    sizeof(struct Spec03ZeroWidth), _Alignof(struct Spec03ZeroWidth), offsetof(struct Spec03ZeroWidth, b),
    sizeof(struct Spec03Unnamed), _Alignof(struct Spec03Unnamed), offsetof(struct Spec03Unnamed, b),
    sizeof(union Spec03ZeroWidthUnion), _Alignof(union Spec03ZeroWidthUnion),
    sizeof(struct Spec03Pair), _Alignof(struct Spec03Pair), offsetof(struct Spec03Pair, b),
    sizeof(struct Spec03Restored), _Alignof(struct Spec03Restored), offsetof(struct Spec03Restored, b),
};
static char spec03_text[32] = "old";
enum Spec03Status { SPEC03_NEGATIVE = -3, SPEC03_READY = 9 };
enum Spec03Status spec03_status = SPEC03_NEGATIVE;
char *spec03_string = spec03_text;
char *spec03_edge;

void fixture_disassembly(void) {
    __asm__ volatile (".rept 1024\n\tnop\n\t.endr");
}

__attribute__((noinline)) void step_line(void) {
    __asm__ volatile (".rept 16\n\tnop\n\t.endr");
    __asm__ volatile ("nop");
}

__attribute__((noinline)) int step_driver(void) {
    fixture_disassembly();
    step_line();
    return 23;
}

#if defined(__x86_64__)
static __attribute__((noinline)) int raw_syscall(void) {
    long result;
    __asm__ volatile (".globl step_getpid_instruction\n"
                      "step_getpid_instruction: syscall\n"
                      : "=a"(result) : "a"((long)SYS_getpid) : "rcx", "r11", "memory");
    return result == getpid() ? 0 : 93;
}
#endif

__attribute__((noinline)) int step_syscall(void) {
    return (int)syscall(SYS_getpid);
}

volatile uintptr_t step_caller;
__attribute__((noinline)) void step_observe(void) {
    step_caller = (uintptr_t)__builtin_return_address(0);
}

// No frame pointer or standard prologue. ARM64 even moves the link out
// of LR before the inner breakpoint, with CFI describing its new home.
extern uintptr_t step_bare(void);
__asm__(".text\n.p2align 2\n.globl step_bare\n.type step_bare, %function\n"
        "step_bare:\n.cfi_startproc\n"
#if defined(__aarch64__)
        "mov x9,x30\n.cfi_register 30,9\nmov x30,xzr\nmov x0,x9\n"
        "nop\nmov x30,x9\n.cfi_restore 30\nret\n"
#else
        "mov (%rsp),%rax\nnop\nmov %rax,(%rsp)\nret\n"
#endif
        ".cfi_endproc\n.size step_bare, .-step_bare\n");

__attribute__((noinline)) int step_bare_call(void) {
    step_caller = step_bare();
    return 23;
}

// Keep the actual tail branches in -O0 builds. Both hops inherit the
// original return link. The final function can even return without RET.
extern uintptr_t step_tail_head(uintptr_t (*last)(void));
extern uintptr_t step_jump_return(void);
__asm__(".text\n.p2align 2\n.globl step_tail_hop\n.type step_tail_hop, %function\n"
        "step_tail_hop:\n.cfi_startproc\n"
#if defined(__aarch64__)
        "br x0\n"
#else
        "jmp *%rdi\n"
#endif
        ".cfi_endproc\n.size step_tail_hop, .-step_tail_hop\n"
        ".globl step_tail_head\n.type step_tail_head, %function\n"
        "step_tail_head:\n.cfi_startproc\n"
#if defined(__aarch64__)
        "b step_tail_hop\n"
#else
        "jmp step_tail_hop\n"
#endif
        ".cfi_endproc\n.size step_tail_head, .-step_tail_head\n"
        ".globl step_jump_return\n.type step_jump_return, %function\n"
        "step_jump_return:\n.cfi_startproc\n"
#if defined(__aarch64__)
        "mov x0,x30\nbr x30\n"
#else
        "pop %rax\n.cfi_adjust_cfa_offset -8\n.cfi_register 16,0\njmp *%rax\n"
#endif
        ".cfi_endproc\n.size step_jump_return, .-step_jump_return\n");

__attribute__((noinline)) int step_tail_call(int jump_return) {
    step_caller = step_tail_head(jump_return ? step_jump_return : step_bare);
    return 23;
}

__attribute__((noinline)) int step_identity(void) {
    step_observe();
    return 23;
}

__attribute__((noinline)) int step_recursive(int depth) {
    if (depth == 0) return 0;
    return step_recursive(depth - 1) + 1;
}

volatile int step_release;
__attribute__((noinline)) void step_wait(int send_signal) {
    if (send_signal) raise(SIGUSR1);
    while (!step_release) {}
}

__attribute__((noinline)) int step_blocked(int send_signal) {
    step_wait(send_signal);
    step_line();
    return 23;
}

void fixture_dense_disassembly(void) {
    __asm__ volatile (".rept 2049\n\tnop\n\t.endr");
}

void fixture_oversized_disassembly(void) {
    __asm__ volatile (".space 16388");
}

static volatile int manual_static_counter = 42;
__attribute__((noinline)) int32_t fixture_delayed_call(int32_t ms) {
    struct timespec left = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&left, &left) && errno == EINTR) {}
    return manual_static_counter;
}

__attribute__((noinline)) int32_t fixture_sum(int32_t a, int32_t b) {
    return a + b;
}

struct DispatchTable { int32_t (*add)(int32_t, int32_t); };
struct DispatchTable fixture_dispatch = { fixture_sum };

__attribute__((noinline)) int fixture_status(unsigned slot, unsigned *present) {
    if (!present || slot >= 8) return -1;
    *present = slot == 7;
    return 0;
}

__attribute__((noinline)) void fixture_stop(struct Packet *argument) {
    asm volatile("" : : "r"(argument) : "memory");
}

// A symbol whose first instruction is already a debugger software trap.
asm(".pushsection .text\n"
    ".balign 4\n"
    ".globl fixture_existing_trap\n"
    ".type fixture_existing_trap, %function\n"
    "fixture_existing_trap:\n"
#if defined(__aarch64__)
    "brk #0\n"
#elif defined(__x86_64__)
    "int3\n"
#endif
    ".size fixture_existing_trap, .-fixture_existing_trap\n"
    ".popsection\n");

static void on_signal(int number) {
    (void)number;
    signal_count++;
}

_Atomic unsigned signal_beat, signal_go;

static void *signal_heartbeat(void *unused) {
    (void)unused;
    for (;;) {
        signal_beat++;
        usleep(1000);
    }
    return NULL;
}

static void *signal_held(void *unused) {
    (void)unused;
    raise(SIGUSR2);
    return NULL;
}

__attribute__((noinline)) int signal_handled_call(void) {
    raise(SIGUSR1);
    raise(SIGPIPE);
    raise(SIGSEGV);
    raise(SIGRTMAX);
    raise(SIGCHLD);
    raise(SIGWINCH);
    return signal_count == 3 ? 38 : 94;
}

static int signal_fixture(const char *mode) {
    struct sigaction once = { .sa_handler = on_signal, .sa_flags = SA_RESETHAND };
    sigemptyset(&once.sa_mask);
    if (sigaction(SIGSEGV, &once, NULL) || signal(SIGUSR1, on_signal) == SIG_ERR ||
        signal(SIGRTMAX, on_signal) == SIG_ERR || signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return 90;
    if (!strcmp(mode, "signal-trap")) {
        raise(SIGUSR1);
        raise(SIGTRAP);
        return signal_count == 1 ? 38 : 92;
    }
    if (!strcmp(mode, "signal-repeat")) {
        raise(SIGUSR1);
        if (signal_count != 0) return 91;
        raise(SIGUSR1);
        return signal_count == 1 ? 38 : 92;
    }
    int result = signal_handled_call();
    if (result != 38 || !strcmp(mode, "signal-handled")) return result;
    pthread_t heartbeat, held;
    if (pthread_create(&heartbeat, NULL, signal_heartbeat, NULL)) return 91;
    while (signal_beat < 5) usleep(1000);
    if (!strcmp(mode, "signal-fault")) {
        *(volatile int *)(uintptr_t)signal_go = 1;
        return 95;
    }
    if (!strcmp(mode, "signal-control")) {
        for (;;) pause();
    }
    if (pthread_create(&held, NULL, signal_held, NULL)) return 92;
    while (!signal_go) usleep(1000);
    // The first delivery reset the handler. This one can safely be discarded.
    raise(SIGSEGV);
    pthread_join(held, NULL);
    return 39;
}

static void *event_worker(void *argument) {
    fixture_stop(argument);
    return NULL;
}

static int event_fixture(void) {
    pthread_t workers[2];
    if (pthread_create(&workers[0], NULL, event_worker, &packet) ||
        pthread_create(&workers[1], NULL, event_worker, &packet))
        return 91;
    pthread_join(workers[0], NULL);
    pthread_join(workers[1], NULL);
    signal(SIGUSR1, on_signal);
    raise(SIGUSR1);
    char input[80];
    puts("enter data");
    fputs("stderr ready\n", stderr);
    fflush(stdout);
    if (!fgets(input, sizeof(input), stdin)) return 92;
    printf("received %s", input);
    return signal_count == 1 ? 37 : 93;
}

static inline __attribute__((always_inline)) void inline_scope_probe(struct Packet *copy) {
    fixture_stop(copy);
    asm volatile("" : : "r"(copy) : "memory");
}

static __attribute__((noinline)) int inline_fixture(void) {
    struct Packet copy = packet;
    inline_scope_probe(&copy);
    return 0;
}

static int child_fixture(void) {
    fixture_stop(&packet);
    return 23;
}

static __attribute__((noinline)) unsigned frame_inner(void) {
    volatile struct Packet local = {.length = 17};
    fixture_stop(&packet);
    return local.length;
}

static __attribute__((noinline)) unsigned frame_outer(void) {
    volatile struct Packet local = {.length = 42};
    return frame_inner() + local.length;
}

static __attribute__((noinline)) int memory_fixture(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *storage = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (storage == MAP_FAILED || mprotect(storage + page, page, PROT_READ)) return 98;
    spec03_edge = storage + page - 2;
    spec03_edge[0] = 'x';
    fixture_stop(&packet);
    return 23;
}

static __attribute__((noinline)) int simultaneous_fixture(const char *gate_path, const char *ready_path) {
    int gate = open(gate_path, O_RDONLY);
    int ready = open(ready_path, O_WRONLY);
    char token;
    if (gate < 0 || ready < 0) return 97;
    while (write(ready, "R", 1) == 1 && read(gate, &token, 1) == 1) {
        if (token == 'O') {
            printf("output %ld\n", (long)getpid());
            fflush(stdout);
        } else {
            fixture_stop(&packet);
        }
    }
    return 0;
}

unsigned *storage_words[2];

static int storage_fixture(int argc, char **argv) {
    for (int i = 2; i < argc; i++) {
        void *handle;
#ifdef __GLIBC__
        if (i == 3 && !strcmp(argv[2], argv[3]))
            handle = dlmopen(LM_ID_NEWLM, argv[i], RTLD_NOW | RTLD_LOCAL);
        else
#endif
            handle = dlopen(argv[i], RTLD_NOW | RTLD_LOCAL);
        if (!handle) return 94;
        unsigned *(*get_word)(void) = (unsigned *(*)(void))dlsym(handle, "fixture_storage");
        if (!get_word) return 95;
        storage_words[i - 2] = get_word();
        *storage_words[i - 2] += (unsigned)(i - 2);
    }
    fixture_stop(&packet);
    return 0;
}

// Keep main's two fixture_stop references unchanged for the xref pagination test.
static __attribute__((noinline)) int progress_fixture(void) {
    volatile struct Packet local = {.length = 17};
    (void)local.length;
    unsigned char request;
    while (read(STDIN_FILENO, &request, 1) == 1) {
        fixture_stop(&packet);
        if (write(STDOUT_FILENO, &request, 1) != 1) return 97;
    }
    return 0;
}

static void *paused_worker(void *unused) {
    (void)unused;
    for (;;) pause();
    return NULL;
}

// Four calls share a return PC. None can return until all four have entered
// and a fifth, unobserved call has crossed that PC on the heartbeat thread.
static pthread_barrier_t parallel_start;
static _Atomic unsigned parallel_ready, parallel_crossed;
static unsigned parallel_spacing, parallel_exit, parallel_delay = 90000;
_Atomic unsigned parallel_beat, parallel_patched;

__attribute__((noinline)) int parallel_body(int id) {
    atomic_fetch_add(&parallel_ready, 1);
    while (!parallel_crossed) usleep(1000);
    if (parallel_exit && id == 0) pthread_exit(NULL);
    usleep(parallel_delay);
    return 100 + id;
}

static __attribute__((noinline)) int parallel_bystander(int id) {
    volatile unsigned char *pc = __builtin_return_address(0);
#if defined(__aarch64__)
    parallel_patched = (*(volatile uint32_t *)pc & 0xffe0001f) == 0xd4200000;
#elif defined(__x86_64__)
    parallel_patched = *pc == 0xcc;
#endif
    return id;
}

__attribute__((noinline)) int parallel_call(int id, int (*fn)(int)) {
    return fn(id);
}

static void *parallel_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    pthread_barrier_wait(&parallel_start);
    if (parallel_spacing && id) usleep(parallel_spacing * id);
    int result = parallel_call(id, parallel_body);
    return (void *)(intptr_t)(result != 100 + id);
}

static int parallel_steps(unsigned spacing) {
    pthread_t workers[4];
    alarm(8);
    parallel_spacing = spacing;
    if (pthread_barrier_init(&parallel_start, NULL, 5)) return 91;
    for (intptr_t i = 0; i < 4; ++i)
        if (pthread_create(&workers[i], NULL, parallel_worker, (void *)i)) return 92;
    pthread_barrier_wait(&parallel_start);
    while (parallel_ready < 4) { ++parallel_beat; usleep(1000); }
    if (parallel_call(4, parallel_bystander) != 4) return 93;
    parallel_crossed = 1;
    for (unsigned i = 0; i < parallel_delay / 1000 + 100; ++i) { ++parallel_beat; usleep(1000); }
    for (int i = 0; i < 4; ++i) {
        void *result;
        if (pthread_join(workers[i], &result) || result) return 94;
    }
    return 0;
}

// The callee cannot return until a *different* thread responds.
_Atomic int step_request, step_ack, step_started;
__attribute__((noinline)) void step_reply(void) { step_ack = 1; }
static _Thread_local int is_step_peer;
volatile uintptr_t step_peer_return;
int step_schedule(void);
static void *step_peer(void *unused) {
    step_started = 1;
    while (!step_request) sched_yield();
    if (unused) {
        is_step_peer = 1;
        step_schedule(); // Return to the same PC before satisfying the waiting caller.
    }
    step_reply();
    return paused_worker(unused);
}
volatile uintptr_t step_saved_slot, step_observed_return, step_outer_fp, step_link;
// Walk the actual frame records across the redirected invocation.
__attribute__((noinline)) void step_walk_chain(void *expected) {
    volatile uintptr_t *inner = __builtin_frame_address(0);
    volatile uintptr_t *outer = (volatile uintptr_t *)inner[0];
    if (outer != expected) _exit(92);
    if (is_step_peer) {
        step_peer_return = outer[1];
        return;
    }
    step_saved_slot = (uintptr_t)&outer[1];
    step_observed_return = outer[1];
    step_link = outer[0];
    sched_yield(); // Keep this a non-leaf on ARM64.
}
__attribute__((noinline)) void step_request_peer(void) {
    step_walk_chain(__builtin_frame_address(0));
    if (is_step_peer) return;
    step_request = 1;
    while (!step_ack) sched_yield();
}
__attribute__((noinline)) int step_schedule(void) {
    if (!is_step_peer) step_outer_fp = (uintptr_t)__builtin_frame_address(0);
    step_request_peer();
    return 23;
}
__attribute__((noinline)) void step_spawn_peer(void) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, step_peer, NULL)) _exit(91);
    step_request_peer();
}
__attribute__((noinline)) int step_spawn(void) {
    step_spawn_peer();
    return 23;
}

__attribute__((noinline)) pid_t step_copy_frame(void) {
    return fork();
}
__attribute__((noinline)) int step_fork(void) {
    pid_t child = step_copy_frame();
    if (!child) _exit(23);
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 23) _exit(92);
    step_line();
    return 23;
}

// Release peers from the first callback. Their traps and fork notification
// can already be queued in the kernel when the debugger restores the byte.
_Atomic unsigned remove_ready, remove_go;
static _Atomic unsigned remove_waiting;
static volatile sig_atomic_t genuine_traps;
static void count_trap(int n) { (void)n; ++genuine_traps; }
__attribute__((noinline)) int remove_site(int n) { return n + 37; }
static void *remove_peer(void *arg) {
    int id = (int)(intptr_t)arg;
    ++remove_waiting;
    while (!remove_go) usleep(100);
    ++remove_ready;
    if (id == 5) {
        pid_t child = fork();
        if (child == 0) {
            // fork may have copied the parent's legitimate raise(SIGTRAP).
            genuine_traps = 0;
            _exit(remove_site(9) == 46 && !genuine_traps ? 0 : 95);
        }
        int status;
        if (child < 0 || waitpid(child, &status, 0) != child ||
            !WIFEXITED(status) || WEXITSTATUS(status)) return (void *)1;
    } else if (id == 4) {
        raise(SIGTRAP);
    }
    return (void *)(intptr_t)(remove_site(id) != id + 37);
}
static int concurrent_remove(int race) {
    pthread_t workers[6];
    alarm(6);
    if (signal(SIGTRAP, count_trap) == SIG_ERR) return 90;
    for (intptr_t i=0; i<6; i++)
        if (pthread_create(&workers[i], NULL, remove_peer, (void *)i)) return 91;
    while (remove_waiting != 6) usleep(100);
    if (race == 1) remove_go = 1;
    if (race == 2) {
        // Keep peers idle through both register updates on the main thread.
        while (!remove_ready) usleep(100);
    }
    if (remove_site(6) != 43) return 92;
    if (race == 2) remove_go = 1;
    for (int i=0; i<6; i++) {
        void *result;
        if (pthread_join(workers[i], &result) || result) return 93;
    }
    return genuine_traps == 1 ? 0 : 94;
}

__attribute__((noinline)) void numeric_decimal(void) { __asm__ volatile("nop"); }
__attribute__((noinline)) void numeric_hex(void) { __asm__ volatile("nop; nop"); }
__asm__(".globl \"42\"\n.set \"42\", numeric_decimal\n"
        ".globl \"0x2a\"\n.set \"0x2a\", numeric_hex\n");

int main(int argc, char **argv) {
    if (argc > 1 && !strncmp(argv[1], "signal-", 7)) return signal_fixture(argv[1]);
    if (argc > 1 && !strcmp(argv[1], "events")) {
        numeric_decimal();
        numeric_hex();
    }
    if (argc > 1 && !strcmp(argv[1], "step-exit")) {
        parallel_exit = 1;
        return parallel_steps(0);
    }
    if (argc > 1 && !strcmp(argv[1], "step-long")) {
        parallel_delay = 900000;
        return parallel_steps(0);
    }
    if (argc > 1 && !strcmp(argv[1], "remove-race")) return concurrent_remove(0);
    if (argc > 1 && !strcmp(argv[1], "hardware-batches")) return concurrent_remove(2);
    if (argc > 1 && !strcmp(argv[1], "once-race")) return concurrent_remove(1);
    if (argc > 1 && !strcmp(argv[1], "hot-probe")) {
        alarm(10);
        while (!remove_go) usleep(100);
        for (int i = 0; i < 96; ++i)
            if (remove_site(i) != i + 37) return 96;
        while (remove_go == 1) usleep(100);
        return remove_site(96) == 133 ? 0 : 97;
    }
    if (argc > 1 && !strcmp(argv[1], "step-parallel")) return parallel_steps(0);
    if (argc > 1 && !strcmp(argv[1], "step-staggered")) return parallel_steps(30000);
    if (argc > 1 && !strcmp(argv[1], "step-tail")) return step_tail_call(0);
    if (argc > 1 && !strcmp(argv[1], "step-tail-jump")) return step_tail_call(1);
    if (argc > 1 && !strcmp(argv[1], "step-bare")) {
        int status = step_bare_call();
        if (argc > 2) {
            int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) return 91;
            close(fd);
        }
        return status;
    }
    if (argc > 1 && !strcmp(argv[1], "step-fork")) return step_fork();
    if (argc > 1 && strcmp(argv[1], "step-spawn") == 0) return step_spawn();
    if (argc > 1 && (!strcmp(argv[1], "step-schedule") || !strcmp(argv[1], "step-reenter"))) {
        pthread_t worker;
        if (pthread_create(&worker, NULL, step_peer, !strcmp(argv[1], "step-reenter") ? argv : NULL))
            return 91;
        return step_schedule();
    }
    if (argc > 1 && strcmp(argv[1], "step-threads") == 0) {
        pthread_t worker;
        if (pthread_create(&worker, NULL, paused_worker, NULL)) return 91;
        return step_driver();
    }
    if (argc > 1 && strcmp(argv[1], "steps") == 0) return step_driver();
#if defined(__x86_64__)
    if (argc > 1 && !strcmp(argv[1], "step-raw-syscall")) return raw_syscall();
#endif
    if (argc > 1 && strcmp(argv[1], "step-syscall") == 0) return step_syscall();
    if (argc > 1 && strcmp(argv[1], "step-identity") == 0) return step_identity();
    if (argc > 1 && strcmp(argv[1], "step-recursion") == 0) return step_recursive(4);
    if (argc > 1 && strcmp(argv[1], "step-timeout") == 0) return step_blocked(0);
    if (argc > 1 && strcmp(argv[1], "step-signal") == 0) return step_blocked(1);
    if (argc > 1 && strcmp(argv[1], "ps-long-name") == 0) {
        if (prctl(PR_SET_NAME, argv[0], 0, 0, 0) < 0) return 98;
        puts("ready");
        fflush(stdout);
        for (;;) pause();
    }
    if (argc > 1 && strcmp(argv[1], "event-history") == 0) {
        for (int i = 0; i < 4100; ++i) {
            pthread_t worker;
            if (pthread_create(&worker, NULL, event_worker, &packet) || pthread_join(worker, NULL))
                return 98;
        }
        return 23;
    }
    if (argc > 1 && strcmp(argv[1], "frame-fields") == 0)
        return frame_outer() == 59 ? 23 : 99;
    if (argc >= 3 && argc <= 4 && strcmp(argv[1], "storage") == 0)
        return storage_fixture(argc, argv);
    if (argc == 4 && strcmp(argv[1], "simultaneous") == 0)
        return simultaneous_fixture(argv[2], argv[3]);
    if (argc > 1 && argv[1][0] == 'i') return inline_fixture();
    if (argc > 1 && argv[1][0] == 'c') return child_fixture();
    if (argc > 1 && argv[1][0] == 'm') return memory_fixture();
    if (argc > 1 && argv[1][0] == 'k') {
        pid_t child = fork();
        if (child == 0) {
            execl(argv[0], argv[0], "child", (char *)NULL);
            _exit(96);
        }
        int status;
        return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status)
            ? WEXITSTATUS(status) : 97;
    }
    if (argc > 2 && argv[1][0] == 'd') {
        for (int i = 0; i < 2; ++i) {
            void *library = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
            if (!library) return 94;
            int (*function)(int) = (int (*)(int))dlsym(library, "fixture_linked");
            if (!function || function(i) != i + 9 || dlclose(library) != 0) return 95;
        }
        return 24;
    }
    if (argc > 1 && argv[1][0] == 'e') return event_fixture();
    if (argc > 1 && argv[1][0] == 'o') {
        pid_t child = fork();
        if (child == 0) _exit(0);
        if (child < 0 || waitpid(child, NULL, 0) != child) return 98;
        puts("stdout tail");
        fputs("stderr tail\n", stderr);
        return 39;
    }
    if (argc > 1 && argv[1][0] == 'f') {
        volatile uintptr_t inaccessible = 0;
        return *(volatile int *)inaccessible;
    }
    if (argc > 1 && argv[1][0] == 'a') {
        if (prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0) < 0) return errno;
        if (!strcmp(argv[1], "attach-signals")) {
            if (signal(SIGUSR1, on_signal) == SIG_ERR || signal(SIGUSR2, SIG_IGN) == SIG_ERR) return 90;
            puts("ready");
            fflush(stdout);
            signal_heartbeat(NULL);
        }
        if (!strcmp(argv[1], "attach-heartbeat")) {
            pthread_t worker;
            if (pthread_create(&worker, NULL, signal_heartbeat, NULL)) return 91;
            while (!signal_beat) usleep(1000);
        }
        if (strcmp(argv[1], "attach-threads") == 0) {
            pthread_t worker;
            if (pthread_create(&worker, NULL, paused_worker, NULL)) return 91;
        }
        puts("ready");
        fflush(stdout);
        if (strcmp(argv[1], "attach-progress") == 0) return progress_fixture();
        for (;;) pause();
    }
    signal(SIGUSR1, on_signal);
    extern int fixture_entry_fields(int, float, struct Packet *, double, unsigned);
    if (!fixture_entry_fields(19, 1.5f, &packet, 2.5, 21)) return 90;
    fixture_stop(&packet);
    watched_copy = watched;
    watched = 44;
    raise(SIGUSR1);
    fixture_stop(&packet);
    for (;;) pause();
}

__attribute__((noinline)) int fixture_lexical_scope(int value) {
    int result = value;
    if (value) {
        volatile long value = result;
        asm volatile("nop"); /* fixture_scope_inner */
        result += value;
    }
    return result;
}


/* The proxy regression must distinguish observing a completed call from
   issuing the same target-side effect a second time. */
unsigned fixture_calls;
__attribute__((noinline)) unsigned fixture_counted(void) {
    return ++fixture_calls;
}


__attribute__((noinline)) int fixture_entry_fields(int first, float x, struct Packet *record,
                                                   double y, unsigned last) {
    volatile int uninitialized = 123;
    return first == 19 && x == 1.5f && record == &packet && y == 2.5 && last == 21 && uninitialized == 123;
}
