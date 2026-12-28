//! Freestanding LP64 headers. Builtins include output, debugger queries and
//! checked memory operations. Other functions need a callable target symbol.
const std = @import("std");

// Declare the stream tag here. Otherwise the typedef's first use of a
// struct tag consults target DWARF even for programs with no external types.
pub const output =
    \\#ifndef __AIDBG_STDIO_H
    \\#define __AIDBG_STDIO_H 1
    \\struct __aidbg_stream;
    \\typedef struct __aidbg_stream FILE;
    \\extern FILE *stdout, *stderr;
    \\extern int printf(const char *, ...);
    \\extern int fprintf(FILE *, const char *, ...);
    \\extern int puts(const char *);
    \\extern int fputs(const char *, FILE *);
    \\extern int fflush(FILE *);
    \\extern int putchar(int);
    \\#endif
    \\
;
const stddef =
    \\#ifndef __AIDBG_STDDEF_H
    \\#define __AIDBG_STDDEF_H 1
    \\typedef unsigned long size_t;
    \\typedef long ptrdiff_t;
    \\#ifndef NULL
    \\#define NULL ((void *)0)
    \\#endif
    \\#define offsetof(t,m) __builtin_offsetof(t,m)
    \\#endif
    \\
;
const stdint =
    \\#ifndef __AIDBG_STDINT_H
    \\#define __AIDBG_STDINT_H 1
    \\typedef signed char int8_t;
    \\typedef unsigned char uint8_t;
    \\typedef short int16_t;
    \\typedef unsigned short uint16_t;
    \\typedef int int32_t;
    \\typedef unsigned uint32_t;
    \\typedef long int64_t, intptr_t, intmax_t;
    \\typedef unsigned long uint64_t, uintptr_t, uintmax_t;
    \\#define INT8_MAX 127
    \\#define UINT8_MAX 255
    \\#define INT16_MAX 32767
    \\#define UINT16_MAX 65535
    \\#define INT32_MAX 2147483647
    \\#define UINT32_MAX 4294967295U
    \\#define INT64_MAX 9223372036854775807L
    \\#define UINT64_MAX 18446744073709551615UL
    \\#define INT8_MIN (-INT8_MAX-1)
    \\#define INT16_MIN (-INT16_MAX-1)
    \\#define INT32_MIN (-INT32_MAX-1)
    \\#define INT64_MIN (-INT64_MAX-1)
    \\#define UINTPTR_MAX UINT64_MAX
    \\#define SIZE_MAX UINT64_MAX
    \\#define INT64_C(x) x##L
    \\#define UINT64_C(x) x##UL
    \\#define UINT32_C(x) x##U
    \\#define INT32_C(x) x
    \\#endif
    \\
;

const headers = std.StaticStringMap([]const u8).initComptime(.{
    .{ "stdio.h", output ++ "#include <stddef.h>\n" },
    .{ "stddef.h", stddef },
    .{ "stdint.h", stdint },
    .{ "stdbool.h", "#define bool _Bool\n#define true 1\n#define false 0\n#define __bool_true_false_are_defined 1\n" },
    .{ "stdalign.h", "#define alignas _Alignas\n#define alignof _Alignof\n" },
    .{ "aidbg.h",
        \\#ifndef __AIDBG_H
        \\#define __AIDBG_H
        \\#include <stdint.h>
        \\#include <signal.h>
        \\extern int aidbg_tid(void);
        \\extern uintptr_t aidbg_reg(const char *);
        \\extern int aidbg_bt(int frames);
        \\extern int aidbg_gdb(const char *query);
        \\extern uint64_t aidbg_monotonic_ms(void);
        \\extern int aidbg_sleep_ms(unsigned ms);
        \\typedef struct { int tid, stopped; char name[64]; } aidbg_thread_info;
        \\typedef struct {
        \\    unsigned index, line;
        \\    uintptr_t pc, sp;
        \\    char function[256], module[256], file[512];
        \\    int truncated, reserved;
        \\} aidbg_frame_info;
        \\#define AIDBG_WRITE 1
        \\#define AIDBG_READ 2
        \\#define AIDBG_ACCESS 3
        \\#define AIDBG_ENTRY 1
        \\#define AIDBG_EXIT 2
        \\#define AIDBG_BOTH 3
        \\typedef struct {
        \\    uintptr_t address;
        \\    uint64_t before, after;
        \\    unsigned length, access;
        \\    uintptr_t pc;
        \\    unsigned configured, access_known, before_is_sample;
        \\} aidbg_watch_t;
        \\typedef struct {
        \\    int si_signo, si_code, si_errno, si_pid;
        \\    unsigned si_uid, has_sender;
        \\    void *si_addr;
        \\    unsigned has_addr, retained;
        \\} aidbg_siginfo_t;
        \\typedef struct {
        \\    long number, result;
        \\    uintptr_t args[6];
        \\    unsigned abi, phase;
        \\    int failed, truncated;
        \\    char name[64], pathname[256];
        \\} aidbg_syscall_t;
        \\extern const aidbg_watch_t *aidbg_watch_info(void);
        \\extern const aidbg_siginfo_t *aidbg_siginfo(void);
        \\extern const aidbg_syscall_t *aidbg_syscall_info(void);
        \\#endif
        \\
    },
    .{ "sys/syscall.h", @embedFile("syscall.h") },
    .{ "signal.h",
        \\#ifndef __AIDBG_SIGNAL_H
        \\#define __AIDBG_SIGNAL_H
        \\#define SIGHUP 1
        \\#define SIGINT 2
        \\#define SIGQUIT 3
        \\#define SIGILL 4
        \\#define SIGTRAP 5
        \\#define SIGABRT 6
        \\#define SIGBUS 7
        \\#define SIGFPE 8
        \\#define SIGKILL 9
        \\#define SIGUSR1 10
        \\#define SIGSEGV 11
        \\#define SIGUSR2 12
        \\#define SIGPIPE 13
        \\#define SIGALRM 14
        \\#define SIGTERM 15
        \\#define SIGSTKFLT 16
        \\#define SIGCHLD 17
        \\#define SIGCONT 18
        \\#define SIGSTOP 19
        \\#define SIGTSTP 20
        \\#define SIGTTIN 21
        \\#define SIGTTOU 22
        \\#define SIGURG 23
        \\#define SIGXCPU 24
        \\#define SIGXFSZ 25
        \\#define SIGVTALRM 26
        \\#define SIGPROF 27
        \\#define SIGWINCH 28
        \\#define SIGIO 29
        \\#define SIGPWR 30
        \\#define SIGSYS 31
        \\typedef int sig_atomic_t;
        \\#endif
        \\
    },
    .{ "inttypes.h",
        \\#include <stdint.h>
        \\#define PRId64 "ld"
        \\#define PRIi64 "li"
        \\#define PRIu64 "lu"
        \\#define PRIx64 "lx"
        \\#define PRIX64 "lX"
        \\#define PRIu32 "u"
        \\#define PRId32 "d"
        \\#define PRIx32 "x"
        \\#define PRIxPTR "lx"
        \\#define PRIuPTR "lu"
        \\#define PRIdPTR "ld"
        \\
    },
    .{ "limits.h",
        \\#define CHAR_BIT 8
        \\#define INT_MAX 2147483647
        \\#define INT_MIN (-INT_MAX-1)
        \\#define UINT_MAX 4294967295U
        \\#define LONG_MAX 9223372036854775807L
        \\#define LONG_MIN (-LONG_MAX-1)
        \\#define ULONG_MAX 18446744073709551615UL
        \\#define LLONG_MAX 9223372036854775807LL
        \\#define LLONG_MIN (-LLONG_MAX-1)
        \\#define ULLONG_MAX 18446744073709551615ULL
        \\
    },
    .{ "stdlib.h",
        \\#include <stddef.h>
        \\extern void *malloc(size_t);
        \\extern void *calloc(size_t, size_t);
        \\extern void *realloc(void *, size_t);
        \\extern void free(void *);
        \\extern long strtol(const char *, char **, int);
        \\extern int atoi(const char *);
        \\
    },
    .{ "string.h",
        \\#include <stddef.h>
        \\extern size_t strlen(const char *);
        \\extern int strcmp(const char *, const char *);
        \\extern int strncmp(const char *, const char *, size_t);
        \\extern void *memcpy(void *, const void *, size_t);
        \\extern void *memmove(void *, const void *, size_t);
        \\extern void *memset(void *, int, size_t);
        \\extern int memcmp(const void *, const void *, size_t);
        \\
    },
    .{ "unistd.h", "extern int getpid(void);\nextern int getppid(void);\n" },
    .{ "math.h", "extern double sqrt(double);\nextern double fabs(double);\nextern double sin(double);\nextern double cos(double);\n" },
});

pub fn get(name: []const u8) ?[]const u8 {
    return headers.get(name);
}
