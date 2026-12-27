extern unsigned adjust(unsigned *);
unsigned f(void) {
    unsigned value = 37;
    unsigned returned = adjust(&value);
    return value + returned;
}
