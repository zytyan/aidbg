volatile int seen;
struct Guard { ~Guard() { seen += 10; } };
__attribute__((noinline)) void fail() { throw 42; }
__attribute__((noinline)) void inner() {
    Guard g;
    try {
        fail();
        seen = -1;
    } catch (int i) {
        seen = i;
        throw;
    }
}
__attribute__((noinline)) void outer() {
    try {
        inner();
    } catch (int x) {
        seen += x;
    }
}
int main() {
    outer();
    seen += 1;
    return 0;
}
