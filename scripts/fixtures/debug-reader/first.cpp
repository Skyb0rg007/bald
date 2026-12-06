#include "shared.h"
extern "C" __declspec(noinline) int helper(Shared *);
extern "C" int entry() {
    Shared local = {41, nullptr};
    return helper(&local);
}
