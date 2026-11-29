volatile int duplicate_global = 1;
int fixture_linked(int input) {
    static volatile int bias = 9;
    return input + bias;
}

/* This DSO-only locator returns an absolute pointer. The non-PIC object
   fixture is deliberately linked at an arbitrary 64-bit runtime address. */
#ifndef AIDBG_LINK_OBJECT
struct LookupFixtureType { int first; };
volatile struct LookupFixtureType fixture_lookup_type;
static unsigned storage_word = 0x12345678;
unsigned *fixture_storage(void) { return &storage_word; }
#endif
