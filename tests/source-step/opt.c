volatile int seen;
__attribute__((noinline)) int tail_c(int n) {
    seen += n;
    return n * 3;
}
__attribute__((noinline)) int tail_b(int n) {
    return tail_c(n+1);
}
int main(int argc,char **argv) {
    int r=tail_b(argc);
    seen += r;
    return seen;
}
