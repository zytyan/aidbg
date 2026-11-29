#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace app {
struct MyType {
    int value;
};

template<class T>
struct Allocator {
    using value_type = T;
    Allocator() = default;
    template<class U> Allocator(const Allocator<U>&) {}
    T* allocate(std::size_t count) { return std::allocator<T>{}.allocate(count); }
    void deallocate(T* ptr, std::size_t count) { std::allocator<T>{}.deallocate(ptr, count); }
};
}

extern "C" {
std::string stdlib_text = "hello";
std::string stdlib_long(40, 'x');
std::string_view stdlib_view = "world";
std::vector<app::MyType> stdlib_vector{{1}, {2}};
std::vector<app::MyType, app::Allocator<app::MyType>> stdlib_custom{{6}, {7}};
std::array<int, 3> stdlib_array{{3, 4, 5}};
}

int main()
{
    return stdlib_text.empty() || stdlib_long.empty() || stdlib_view.empty() ||
           stdlib_vector.empty() || stdlib_custom.empty() || stdlib_array.empty();
}
