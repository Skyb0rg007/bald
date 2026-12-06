#include "shared.h"
int global_value = 1;
static volatile int file_static = 0;
extern "C" __declspec(noinline) int helper(Shared *input) {
    volatile int answer = input->value + global_value;
    return answer + file_static + (input->next != nullptr);
}
