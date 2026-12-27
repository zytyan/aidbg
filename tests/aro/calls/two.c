extern unsigned adjust(unsigned *);
unsigned f(void) {
    unsigned a = 50;
    unsigned b = 90;
    unsigned x = adjust(&a);
    unsigned y = adjust(&b);
    return a + b + x + y;
}
