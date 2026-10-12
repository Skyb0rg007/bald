//! Reuse GNU libc's public, per-process CPU-feature cache when available.

#[cfg(bald_glibc_cpu_features)]
fn cached_flags() -> u32 {
    unsafe extern "C" {
        fn bald_cached_cpu_features() -> u32;
    }
    static FLAGS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    // SAFETY: the SDK-compiled shim reads libc's public CPU tables, initialized
    // before Rust executes. It takes no pointers and returns an unsigned int.
    *FLAGS.get_or_init(|| unsafe { bald_cached_cpu_features() })
}

#[cfg(all(
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    not(bald_glibc_cpu_features)
))]
fn leaf_one_ecx() -> u32 {
    static FEATURES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    // Older GNU SDKs lack the public cache API. CPUID leaf 1 and OS-managed
    // XMM state are baseline x86-64 facilities; only query this leaf once.
    *FEATURES.get_or_init(|| std::arch::x86_64::__cpuid(1).ecx)
}

/// AES needs baseline XMM state, rather than AVX extended OS register state.
#[inline]
pub fn has_aes() -> bool {
    #[cfg(bald_glibc_cpu_features)]
    {
        cfg!(target_feature = "aes") || cached_flags() & 1 != 0
    }
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu",
        not(bald_glibc_cpu_features)
    ))]
    {
        cfg!(target_feature = "aes") || leaf_one_ecx() & (1 << 25) != 0
    }
    #[cfg(all(
        target_arch = "x86_64",
        not(all(target_os = "linux", target_env = "gnu"))
    ))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// POPCNT uses ordinary integer registers and needs no OS-state probe.
#[inline]
pub fn has_popcnt() -> bool {
    #[cfg(bald_glibc_cpu_features)]
    {
        cfg!(target_feature = "popcnt") || cached_flags() & 2 != 0
    }
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "linux",
        target_env = "gnu",
        not(bald_glibc_cpu_features)
    ))]
    {
        cfg!(target_feature = "popcnt") || leaf_one_ecx() & (1 << 23) != 0
    }
    #[cfg(all(
        target_arch = "x86_64",
        not(all(target_os = "linux", target_env = "gnu"))
    ))]
    {
        std::arch::is_x86_feature_detected!("popcnt")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// SHA-256's accelerated implementation also requires SSE4.1 and SSSE3.
#[inline]
pub fn has_sha256() -> bool {
    #[cfg(bald_glibc_cpu_features)]
    {
        let flags = cached_flags();
        (cfg!(target_feature = "sha") || flags & 4 != 0)
            && (cfg!(target_feature = "sse4.1") || flags & 8 != 0)
            && (cfg!(target_feature = "ssse3") || flags & 16 != 0)
    }
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "x86"),
        not(bald_glibc_cpu_features)
    ))]
    {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        false
    }
}

/// AVX2 needs hardware support and operating-system YMM register-state support.
#[inline]
pub fn has_avx2() -> bool {
    #[cfg(bald_glibc_cpu_features)]
    {
        cfg!(target_feature = "avx2") || cached_flags() & 32 != 0
    }
    #[cfg(all(target_arch = "x86_64", not(bald_glibc_cpu_features)))]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    #[test]
    fn matches_standard_feature_detection() {
        assert_eq!(super::has_aes(), std::arch::is_x86_feature_detected!("aes"));
        assert_eq!(
            super::has_popcnt(),
            std::arch::is_x86_feature_detected!("popcnt")
        );
        assert_eq!(
            super::has_sha256(),
            std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
        );
        // GNU runtime policy may disable AVX2 even when Rust reports support.
        // A positive answer must include Rust's hardware/OS guarantee.
        assert!(!super::has_avx2() || std::arch::is_x86_feature_detected!("avx2"));
    }
}
