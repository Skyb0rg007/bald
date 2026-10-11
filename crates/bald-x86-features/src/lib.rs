//! Narrow runtime probes for features using baseline x86-64 register state.

#[cfg(target_arch = "x86_64")]
fn leaf_one_ecx() -> u32 {
    static FEATURES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    // CPUID leaf 1 and OS-managed XMM state are baseline x86-64 facilities.
    *FEATURES.get_or_init(|| std::arch::x86_64::__cpuid(1).ecx)
}

/// AES needs baseline XMM state, rather than AVX extended OS register state.
pub fn has_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        cfg!(target_feature = "aes") || leaf_one_ecx() & (1 << 25) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// POPCNT uses ordinary integer registers and needs no OS-state probe.
pub fn has_popcnt() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        cfg!(target_feature = "popcnt") || leaf_one_ecx() & (1 << 23) != 0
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
    }
}
