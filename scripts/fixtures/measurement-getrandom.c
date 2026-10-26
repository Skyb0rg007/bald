/* Benchmark-only deterministic Linux getrandom fixture. Never ship/preload in
 * production. Both measured arms receive the same explicitly recorded seed.
 * Reset for each call so unrelated startup calls cannot consume linker keys.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/types.h>

ssize_t getrandom(void *buffer, size_t size, unsigned int flags) {
    (void)flags;
    const char *text = getenv("BALD_BENCH_RNG_SEED");
    uint64_t state = 0;
    if (text != NULL) {
        if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text += 2;
        for (; *text; ++text) {
            unsigned int digit = *text >= '0' && *text <= '9' ? *text - '0' :
                *text >= 'a' && *text <= 'f' ? *text - 'a' + 10 :
                *text >= 'A' && *text <= 'F' ? *text - 'A' + 10 : 0;
            state = (state << 4) | digit;
        }
    }
    unsigned char *bytes = buffer;
    uint64_t word = 0;
    for (size_t i = 0; i < size; ++i) {
        if ((i & 7) == 0) {
            state += UINT64_C(0x9e3779b97f4a7c15);
            word = state;
            word = (word ^ (word >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
            word = (word ^ (word >> 27)) * UINT64_C(0x94d049bb133111eb);
            word ^= word >> 31;
        }
        bytes[i] = (unsigned char)(word >> ((i & 7) * 8));
    }
    return (ssize_t)size;
}
