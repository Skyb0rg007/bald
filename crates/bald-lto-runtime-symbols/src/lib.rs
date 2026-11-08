//! Packed target-specific LLVM runtime libcall membership, used only by LTO.
use rustc_hash::FxHashSet;

fn profile(triple: &[u8]) -> Option<usize> {
    let triple = std::str::from_utf8(triple).ok()?;
    let arch = triple.split('-').next()?;
    let arch = match arch {
        "amd64" => "x86_64",
        "i486" | "i586" | "i686" => "i386",
        "aarch64_be" | "arm64" => "aarch64",
        "ppc" => "powerpc",
        "ppc64" => "powerpc64",
        "ppc64le" => "powerpc64le",
        "sparc64" => "sparcv9",
        arch if arch.starts_with("arm") || arch.starts_with("thumb") => "armv7",
        arch => arch,
    };
    if matches!(arch, "wasm32" | "wasm64") {
        let os = if triple.split('-').any(|part| part == "emscripten") {
            "emscripten"
        } else if triple.split('-').any(|part| part.starts_with("wasi")) {
            "wasi"
        } else {
            "unknown"
        };
        let key = format!("{arch}-unknown-{os}");
        return include_str!("../runtime-data/profiles.txt").lines().position(|profile| profile == key);
    }
    if triple.split('-').any(|part| part == "windows") {
        let env = if triple.ends_with("gnu") { "gnu" } else { "msvc" };
        let key = format!("{arch}-unknown-windows-{env}");
        return include_str!("../runtime-data/profiles.txt").lines().position(|profile| profile == key);
    }
    let os = ["linux", "freebsd", "openbsd", "netbsd", "solaris", "fuchsia"]
        .into_iter()
        .find(|os| triple.split('-').any(|part| part.starts_with(os)))
        .unwrap_or("none");
    let env = if arch == "armv7" && (os == "linux" || os == "none") {
        ["gnueabihf", "gnueabi", "eabihf", "eabi"].into_iter().find(|env| triple.ends_with(env))
    } else {
        None
    };
    let mobile = triple
        .split('-')
        .skip_while(|part| !part.starts_with("linux"))
        .skip(1)
        .find(|part| part.starts_with("android") || part.starts_with("ohos"));
    let suffix = match (os, env) {
        ("linux", _) if mobile.is_some_and(|env| env.starts_with("android")) => "linux-android".into(),
        ("linux", _) if arch == "armv7" && mobile.is_some_and(|env| env.starts_with("ohos")) => "linux-ohos".into(),
        ("linux", Some(env)) | ("none", Some(env)) => format!("{os}-{env}"),
        ("linux", _) if triple.contains("musl") => "linux-musl".into(),
        ("linux" | "solaris", _) => format!("{os}-gnu"),
        ("none", _) => "none-elf".into(),
        _ => os.into(),
    };
    let key = format!("{arch}-unknown-{suffix}");
    include_str!("../runtime-data/profiles.txt").lines().position(|profile| profile == key)
}

/// Correct an optional compiler list for the target ABI, or use pinned fallback data.
pub fn runtime_names(triple: &[u8], compiler_names: Option<Vec<Vec<u8>>>) -> FxHashSet<Vec<u8>> {
    let index = profile(triple);
    let mut symbols: FxHashSet<Vec<u8>> = compiler_names.unwrap_or_default().into_iter().collect();
    let no_api = symbols.is_empty();
    // The stable C API before LLVM 22 lists target-independent default names.
    // Apply pinned target exclusions/additions, retaining new compiler names.
    for line in include_str!("../runtime-data/membership.txt").lines() {
        let (name, bits) = line.split_once(' ').unwrap();
        if let Some(index) = index {
            let available = bits
                .as_bytes()
                .iter()
                .rev()
                .nth(index / 4)
                .and_then(|byte| (*byte as char).to_digit(16))
                .is_some_and(|bits| bits & (1 << (index % 4)) != 0);
            if available {
                symbols.insert(name.as_bytes().to_vec());
            } else {
                symbols.remove(name.as_bytes());
            }
        } else if no_api && matches!(name, "memcpy" | "memmove" | "memset" | "memcmp") {
            symbols.insert(name.as_bytes().to_vec());
        }
    }
    symbols
}
/// Correct runtime membership while retaining LLVM's observable extraction order.
/// Borrow the compiler's names during correction instead of copying them.
pub fn runtime_names_ordered(triple: &[u8], compiler_names: Vec<String>) -> Vec<String> {
    let index = profile(triple);
    let mut symbols: FxHashSet<&str> = compiler_names.iter().map(String::as_str).collect();
    let no_api = symbols.is_empty();
    for line in include_str!("../runtime-data/membership.txt").lines() {
        let (name, bits) = line.split_once(' ').unwrap();
        if let Some(index) = index {
            let available = bits
                .as_bytes()
                .iter()
                .rev()
                .nth(index / 4)
                .and_then(|byte| (*byte as char).to_digit(16))
                .is_some_and(|bits| bits & (1 << (index % 4)) != 0);
            if available {
                symbols.insert(name);
            } else {
                symbols.remove(name);
            }
        } else if no_api && matches!(name, "memcpy" | "memmove" | "memset" | "memcmp") {
            symbols.insert(name);
        }
    }
    let retained: Vec<_> = compiler_names.iter().map(|name| symbols.remove(name.as_str())).collect();
    let mut added: Vec<_> = symbols.into_iter().map(str::to_owned).collect();
    added.sort_unstable();
    let mut ordered: Vec<_> =
        compiler_names.into_iter().zip(retained).filter_map(|(name, keep)| keep.then_some(name)).collect();
    ordered.extend(added);
    ordered
}

#[cfg(test)]
mod tests {
    use super::{profile, runtime_names, runtime_names_ordered};
    fn contains(triple: &[u8], name: &str) -> bool {
        let index = profile(triple).unwrap();
        let bits = include_str!("../runtime-data/membership.txt")
            .lines()
            .find_map(|line| {
                let (candidate, bits) = line.split_once(' ')?;
                (candidate == name).then_some(bits)
            })
            .unwrap();
        bits.as_bytes()
            .iter()
            .rev()
            .nth(index / 4)
            .and_then(|byte| (*byte as char).to_digit(16))
            .is_some_and(|bits| bits & (1 << (index % 4)) != 0)
    }
    #[test]
    fn compiler_triple_spellings_select_the_same_abi_membership() {
        for (alias, canonical) in [
            ("amd64-unknown-openbsd7.5", "x86_64-unknown-openbsd"),
            ("i686-unknown-freebsd14.1", "i386-unknown-freebsd"),
            ("aarch64-unknown-netbsd10.0", "aarch64-unknown-netbsd"),
            ("sparc64-unknown-linux-gnu", "sparcv9-unknown-linux-gnu"),
            ("arm64-pc-windows-msvc19.33.0", "aarch64-unknown-windows-msvc"),
            ("arm64-w64-windows-gnu", "aarch64-unknown-windows-gnu"),
            ("arm64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"),
            ("armv7-unknown-linux-android21", "armv7-unknown-linux-android"),
            ("aarch64-unknown-linux-android34", "aarch64-unknown-linux-android"),
            ("x86_64-unknown-linux-android35", "x86_64-unknown-linux-android"),
        ] {
            assert_eq!(profile(alias.as_bytes()), profile(canonical.as_bytes()), "{alias}");
            let expected = runtime_names(canonical.as_bytes(), None);
            assert_eq!(runtime_names(alias.as_bytes(), None), expected, "{alias}");
            let compiler = ["memcpy", "__divsi3", "__future_runtime"].map(str::to_owned).to_vec();
            assert_eq!(
                runtime_names_ordered(alias.as_bytes(), compiler.clone()),
                runtime_names_ordered(canonical.as_bytes(), compiler),
                "{alias}"
            );
        }
        assert!(contains(b"amd64-unknown-openbsd7.5", "__guard_local"));
        assert!(!contains(b"amd64-unknown-openbsd7.5", "__stack_chk_guard"));
        assert!(contains(b"armv7-unknown-linux-android21", "__aeabi_idiv"));
        assert!(!contains(b"armv7-unknown-linux-android21", "__divsi3"));
        assert!(contains(b"arm64-unknown-linux-android34", "__safestack_pointer_address"));
        assert_eq!(profile(b"armv7-android-linux-gnueabi"), profile(b"armv7-unknown-linux-gnueabi"));
        assert_ne!(profile(b"x86_64-unknown-notopenbsd7.5"), profile(b"x86_64-unknown-openbsd"));
    }
    #[test]
    fn openharmony_arm_aliases_use_the_measured_aeabi_membership() {
        for alias in [
            "arm-linux-ohos",
            "armv7-unknown-linux-ohos",
            "thumbv7-unknown-linux-ohos6.0",
            "armebv7-unknown-linux-ohos",
        ] {
            assert_eq!(profile(alias.as_bytes()), profile(b"armv7-unknown-linux-ohos"));
            for name in ["__aeabi_idiv", "__aeabi_dadd", "__aeabi_uread4", "memcpy"] {
                assert!(contains(alias.as_bytes(), name), "{alias}/{name}");
            }
            for name in ["__divsi3", "__adddf3", "sincos", "sincosf", "sincosl", "__safestack_pointer_address"] {
                assert!(!contains(alias.as_bytes(), name), "{alias}/{name}");
            }
            let compiler = ["__divsi3", "__adddf3", "sincos", "__safestack_pointer_address", "__future_runtime"]
                .map(str::to_owned)
                .to_vec();
            let expected =
                runtime_names(alias.as_bytes(), Some(compiler.iter().map(|name| name.as_bytes().to_vec()).collect()));
            assert!(expected.contains(b"__future_runtime".as_slice()));
            assert_eq!(
                runtime_names_ordered(alias.as_bytes(), compiler)
                    .into_iter()
                    .map(String::into_bytes)
                    .collect::<rustc_hash::FxHashSet<_>>(),
                expected
            );
        }
        assert_eq!(profile(b"armv7-ohos-linux-gnueabi"), profile(b"armv7-unknown-linux-gnueabi"));
    }

    #[test]
    fn ordered_names_keep_membership_and_first_compiler_occurrence() {
        for triple in [
            b"wasm32-unknown-unknown".as_slice(),
            b"wasm64-unknown-wasi",
            b"x86_64-unknown-linux-gnu",
            b"future-target",
        ] {
            let compiler: Vec<_> = ["memcpy", "__future_runtime", "memset", "memcpy", "__gnu_f2h_ieee"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            let expected = runtime_names(triple, Some(compiler.iter().map(|name| name.as_bytes().to_vec()).collect()));
            let ordered = runtime_names_ordered(triple, compiler);
            assert_eq!(ordered.len(), expected.len());
            assert!(ordered.iter().all(|name| expected.contains(name.as_bytes())));
            assert_eq!(&ordered[..3], ["memcpy", "__future_runtime", "memset"]);
        }
    }
    #[test]
    fn compiler_names_are_corrected_without_discarding_new_runtime_entries() {
        let symbols = runtime_names(
            b"x86_64-unknown-linux-gnu",
            Some(vec![b"__aeabi_dadd".to_vec(), b"__new_compiler_runtime".to_vec()]),
        );
        assert!(symbols.contains(b"memset".as_slice()));
        assert!(symbols.contains(b"__udivti3".as_slice()));
        assert!(symbols.contains(b"__new_compiler_runtime".as_slice()));
        assert!(!symbols.contains(b"__aeabi_dadd".as_slice()));
        let fallback = runtime_names(b"i686-pc-windows-msvc", None);
        assert!(fallback.contains(b"memset".as_slice()));
        assert!(!fallback.contains(b"___chkstk_ms".as_slice()));
    }
    #[test]
    fn wasm_profiles_correct_legacy_compiler_names_and_preserve_target_extensions() {
        for triple in
            [b"wasm32-unknown-unknown".as_slice(), b"wasm64-unknown-wasi", b"wasm32-wasip1", b"wasm64-unknown-wasip2"]
        {
            let symbols = runtime_names(
                triple,
                Some(vec![b"__gnu_f2h_ieee".to_vec(), b"__gnu_h2f_ieee".to_vec(), b"__future_runtime".to_vec()]),
            );
            assert!(!symbols.contains(b"__gnu_f2h_ieee".as_slice()));
            assert!(!symbols.contains(b"__gnu_h2f_ieee".as_slice()));
            assert!(symbols.contains(b"memset".as_slice()));
            assert!(symbols.contains(b"__divti3".as_slice()));
            assert!(symbols.contains(b"__future_runtime".as_slice()));
            assert!(!symbols.contains(b"__small_printf".as_slice()));
        }
        for triple in [b"wasm32-unknown-emscripten".as_slice(), b"wasm64-unknown-emscripten"] {
            assert!(runtime_names(triple, None).contains(b"__small_printf".as_slice()));
        }
    }
    #[test]
    fn llvm23_additions_follow_pinned_target_membership_with_old_or_absent_compiler_lists() {
        let extra =
            ["__safestack_unsafe_stack_ptr", "__aeabi_uread4", "__aeabi_uread8", "__aeabi_uwrite4", "__aeabi_uwrite8"];
        for (triple, safestack, unaligned) in [
            ("x86_64-unknown-linux-gnu", true, false),
            ("aarch64-unknown-linux-gnu", true, false),
            ("armv7-unknown-linux-gnueabihf", true, true),
            ("armv7-unknown-linux-gnu", true, false),
            ("riscv64-unknown-linux-gnu", true, false),
            ("s390x-unknown-linux-gnu", true, false),
            ("x86_64-unknown-windows-msvc", true, false),
            ("aarch64-unknown-windows-msvc", true, false),
            ("armv7-unknown-windows-msvc", true, false),
            ("wasm32-unknown-unknown", false, false),
            ("wasm64-unknown-wasi", false, false),
        ] {
            let fallback = runtime_names(triple.as_bytes(), None);
            let legacy = runtime_names(triple.as_bytes(), Some(vec![b"memcpy".to_vec()]));
            let ordered = runtime_names_ordered(triple.as_bytes(), vec!["memcpy".into()]);
            for (index, name) in extra.iter().enumerate() {
                let expected = if index == 0 { safestack } else { unaligned };
                assert_eq!(fallback.contains(name.as_bytes()), expected, "{triple}: {name}");
                assert_eq!(legacy.contains(name.as_bytes()), expected, "{triple}: {name}");
                assert_eq!(ordered.iter().any(|candidate| candidate == name), expected, "{triple}: {name}");
            }
        }
    }
    #[test]
    fn target_membership_keeps_abi_overrides_out_of_other_targets() {
        assert!(contains(b"x86_64-pc-linux-gnu", "memset"));
        assert!(contains(b"i686-pc-windows-msvc", "memset"));
        assert!(contains(b"x86_64-w64-windows-gnu", "___chkstk_ms"));
        assert!(!contains(b"x86_64-pc-windows-msvc", "___chkstk_ms"));
        assert!(contains(b"x86_64-pc-linux-gnu", "__udivti3"));
        assert!(!contains(b"x86_64-pc-linux-gnu", "__aeabi_memset"));
        assert!(!contains(b"x86_64-pc-linux-gnu", "__gnu_f2h_ieee"));
        assert!(!contains(b"arm-unknown-linux-gnueabihf", "__aeabi_memset"));
        assert!(contains(b"arm-unknown-linux-gnueabihf", "__aeabi_dadd"));
        assert!(!contains(b"x86_64-pc-linux-gnu", "__aeabi_dadd"));
        assert!(contains(b"arm-unknown-linux-gnueabihf", "__gnu_f2h_ieee"));
        assert!(!contains(b"aarch64-linux-musl", "__addxf3"));
        assert!(contains(b"x86_64-unknown-linux-gnu", "__addxf3"));
    }
}
