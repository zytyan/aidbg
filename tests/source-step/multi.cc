template <class T> __attribute__((noinline)) T f(T x) {
    volatile T y = x + 1;
    return y;
}
int main() {
    return f(1) + f(2L);
}
