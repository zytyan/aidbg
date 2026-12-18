volatile int seen;
static __attribute__((always_inline)) inline int bump(int n) {
    seen += n;
    return n + 1;
}
int main(int argc, char **argv) {
    seen = 0;
    int r = bump(argc);
    seen += r;
    return 0;
}
