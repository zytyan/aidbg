#include <aidbg.h>
int main(void) {
    Port *p = (Port *)aidbg_arg("packet");
    unsigned seed = (unsigned)aidbg_arg("seed");
    return (int)(p[0].id + seed);
}
