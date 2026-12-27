#include <aidbg.h>
int main(void) {
    return (int)((unsigned)aidbg_arg("seed") + (unsigned)aidbg_arg("bias"));
}
