#include <setjmp.h>
static jmp_buf buf;
static volatile int seen;
__attribute__((noinline)) static void skip(void) {
    longjmp(buf, 9);
}
__attribute__((noinline)) static void middle(void) {
    skip();
    seen = -2;
}
int main(void) {
    int r = setjmp(buf);
    if (!r) {
        middle();
        seen = -1;
    } else {
        seen = r;
    }
    return 0;
}
