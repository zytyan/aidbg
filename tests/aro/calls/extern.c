extern unsigned counter;

unsigned f(void) {
    ++counter;
    return counter;
}
