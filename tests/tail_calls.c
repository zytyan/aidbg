// Compile with optimization and DWARF call-site information. Keep A
// physical and let the compiler eliminate B's frame with a tail jump.
__attribute__((noinline)) int tail_c(int n) {
    return n * 3;
}

__attribute__((noinline)) int tail_b(int n) {
    return tail_c(n + 1);
}

__attribute__((noinline)) int tail_a(int n) {
    return tail_b(n) + 7;
}

int main(int argc, char **argv) {
    (void)argv;
    return tail_a(argc) != 13;
}
