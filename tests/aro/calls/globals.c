extern unsigned adjust(unsigned *);
unsigned counter = 10;
static unsigned seed = 5;
unsigned zero;

unsigned f(void) {
    static unsigned visits;
    ++visits;
    ++seed;
    adjust(&counter);
    return counter + visits + seed + zero;
}
