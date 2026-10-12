#include <features.h>
#if !__GLIBC_PREREQ(2, 33)
#error "The public x86 CPU-feature API requires glibc 2.33"
#endif
#include <sys/platform/x86.h>

/* Public SDK macros over libc's already initialized tables. AVX2 uses ACTIVE,
 * including OS extended-state checks. The other features use baseline state. */
unsigned int bald_cached_cpu_features(void) {
    return (CPU_FEATURE_PRESENT(AES) ? 1u : 0u)
        | (CPU_FEATURE_PRESENT(POPCNT) ? 2u : 0u)
        | (CPU_FEATURE_PRESENT(SHA) ? 4u : 0u)
        | (CPU_FEATURE_PRESENT(SSE4_1) ? 8u : 0u)
        | (CPU_FEATURE_PRESENT(SSSE3) ? 16u : 0u)
        | (CPU_FEATURE_ACTIVE(AVX2) ? 32u : 0u);
}
