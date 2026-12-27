#include <aidbg.h>
int main(void) {
    Port *ports_at_hit = (Port *)aidbg_arg("packet");
    unsigned n = (unsigned)aidbg_arg("count");
    unsigned sum = (unsigned)aidbg_arg("seed");
    for (unsigned i = 0; i < n; ++i)
        if (ports_at_hit[i].ready) sum += ports_at_hit[i].id;
    return (int)sum;
}
