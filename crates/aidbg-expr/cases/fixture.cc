#include <vector>
volatile int visits;
int counted() { return ++visits; }
namespace lab {
std::vector<int> numbers = {3, 5, 7};
struct Bits { signed signed_value:5; unsigned flag:3; } bits = {-3, 5};
union Variant { int as_int; float as_float; } variant = {31};
enum class Color : unsigned { green = 7 };
template<class T, int N> struct Box { T data[N]; };
Box<Box<int, 2>, 2> boxes = {{{{11, 13}}, {{17, 19}}}};
struct Left { int tag = 3; };
struct Right { int tag = 5; };
struct Base {
    int code = 9;
    virtual int value() const { return 10; }
};
struct Derived : Base, Left, Right {
    int code = 17;
    int value() const override { ++visits; return 20; }
    int add(int x) const { ++visits; return code + x; }
    int add(double x) const { ++visits; return code + int(x) + 1; }
    __attribute__((noinline)) void checkpoint(int code) const { __asm__ volatile(".globl expr_stop_case\nexpr_stop_case: nop"); (void)code; }
};
struct Proxy {
    Derived *ptr;
    Derived *operator->() const { ++visits; return ptr; }
    int operator[](int i) const { ++visits; return 30 + i; }
    int operator+(int i) const { ++visits; return 40 + i; }
    operator bool() const { ++visits; return true; }
};
Derived object;
Base *base = &object;
Derived &ref = object;
const Derived *const_ptr = &object;
int Derived::*field = &Derived::code;
int (Derived::*method)(int) const = &Derived::add;
Proxy proxy{&object};
Color color = Color::green;
}
int main() { lab::object.checkpoint(18 + lab::numbers[1]); }
