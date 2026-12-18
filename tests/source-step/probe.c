volatile int seen;
__attribute__((noinline)) int leaf(int n) {
    seen += n;
    return n;
}
__attribute__((noinline)) int rec(int depth) {
    int k = 0;
    if (depth) k = rec(depth-1);
    seen += depth;
    if (depth) return k;
    return 10;
}
int main(void) {
    int v = 0;
    // hole
    v = leaf(1) + leaf(2);
    for (int i = 0; i < 3; ++i) {
        seen += i;
    }
    v += rec(2);
    seen += v;
    return 0;
}
