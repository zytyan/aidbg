extern unsigned counter;
extern unsigned start_async(unsigned *);
extern unsigned wait_for_completion(void);

unsigned f(void) {
    unsigned value = counter;
    start_async(&value);
    wait_for_completion();
    counter = value;
    return counter;
}
