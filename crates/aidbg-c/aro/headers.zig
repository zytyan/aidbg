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
        \\#include <stdint.h>
        \\extern int aidbg_wait(int timeout_ms);
        \\extern int aidbg_hit(const char *);
        \\extern int aidbg_tid(void);
        \\extern uintptr_t aidbg_reg(const char *);
        \\extern int aidbg_bt(int frames);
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
