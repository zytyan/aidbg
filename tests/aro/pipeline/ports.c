#define COUNT 343u
extern Port ports[COUNT];

unsigned f(void) {
    unsigned sum = 0;
    for (unsigned i = 0; i < COUNT; ++i) {
        if (ports[i].ready)
            sum += ports[i].id;
    }
    return sum;
}
