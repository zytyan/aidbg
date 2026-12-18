volatile int seen;
__attribute__((noinline)) void raise_exception() {
    throw 42;
}
int main() {
    try {
        raise_exception();
        seen = 7;
    } catch (int n) {
        seen = n;
    }
    return 0;
}
