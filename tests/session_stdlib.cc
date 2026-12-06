#include <array>
#include <deque>
#include <forward_list>
#include <list>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <unordered_set>
#include <variant>
#include <map>
#include <unordered_map>
#include <string>
#include <string_view>
#include <vector>

int gdb_signature(int a, int b) { return a + b; }
namespace app {
struct Primary { virtual ~Primary() = default; };
struct Secondary { virtual ~Secondary() = default; };
struct Derived : Primary, Secondary {};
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
app::Derived stdlib_poly;
app::Secondary *stdlib_secondary = &stdlib_poly;
std::set<int> stdlib_set{13, 5, 11};
std::unordered_set<int> stdlib_hash_set{7, 19};
std::list<int> stdlib_list{4, 8, 16};
std::forward_list<int> stdlib_forward{1, 2, 3};
std::deque<int> stdlib_deque = [] {
    std::deque<int> result;
    for (int i = 0; i < 1030; ++i) result.push_back(i);
    for (int i = 0; i < 1022; ++i) result.pop_front();
    return result;
}();
std::list<int> stdlib_empty_list;
std::set<int> stdlib_empty_set;
std::forward_list<int> stdlib_empty_forward;
std::deque<int> stdlib_empty_deque;
std::optional<int> stdlib_optional{17};
std::optional<int> stdlib_none{};
std::variant<int, long> stdlib_variant{31L};
std::tuple<int,long> stdlib_tuple{7, 9L};
std::unique_ptr<int> stdlib_unique = std::make_unique<int>(44);
std::shared_ptr<int> stdlib_shared = std::make_shared<int>(55);
std::weak_ptr<int> stdlib_weak = stdlib_shared;
std::map<int,int> stdlib_map{{3,30},{1,10}};
std::unordered_map<int,int> stdlib_hash{{7,70},{9,90}};
std::vector<bool> stdlib_bits{true,false,true,false,false,true,false,true,true};
std::wstring stdlib_wide = L"wide";
std::u16string_view stdlib_utf16 = u"\u8bfb\U0001f642";
std::u32string stdlib_utf32 = U"\U0001f642";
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
