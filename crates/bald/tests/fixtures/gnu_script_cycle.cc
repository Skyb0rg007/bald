#include <cstdio>
#include <stdexcept>
extern int shared_value;
extern "C" int shared_get(void);
static int constructed;
__attribute__((constructor)) static void construct(void) { constructed = 7; }
thread_local int tls_value = 5;
__attribute__((noinline)) static int thrower(int depth) {
    if (depth == 0) throw std::runtime_error("deep");
    return thrower(depth - 1) + 1;
}
int main() {
    int caught = 0;
    try { thrower(3); } catch (const std::exception &) { caught = 1; }
    tls_value += shared_get();
    std::printf("%d %d %d %d\n", caught, constructed, shared_value, tls_value);
    return caught && constructed == 7 && shared_value == 11 ? 0 : 1;
}
