extern unsigned start_async(unsigned *);
extern unsigned wait_for_completion(void);

unsigned f(void) {
    unsigned value = 37;
    start_async(&value);
    wait_for_completion();
    return value;
}
