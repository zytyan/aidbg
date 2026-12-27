extern unsigned adjust(unsigned *);

unsigned f(void) {
    unsigned outer = 30;
    unsigned total = 0;
    adjust(&outer);
    {
        unsigned x = 10;
        adjust(&x);
        total += x;
    }
    {
        unsigned x = 20;
        adjust(&x);
        total += x;
    }
    return outer + total;
}
