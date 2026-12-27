extern Port ports[343];
extern unsigned adjust(unsigned *);
unsigned f(void) {
    unsigned sum = 0;
    for (unsigned i = 0; i < 343u; ++i)
        if (ports[i].ready) sum += ports[i].id;
    unsigned r = adjust(&sum);
    return sum + r + ports[0].id;
}
