//! Which LLVMgold options leave a cached output reusable. The command line
//! hash already covers every option; what matters is what an option makes
//! the plugin do besides compiling the bitcode it was given. Options that
//! write side outputs or diagnostics (`save-temps`, `obj-path=`, `emit-*`,
//! remarks, `dwo_dir=`, index-only links, `debug-pass-manager`), read a file
//! this proof does not know about, or are not known at all, decline.

/// Options that only steer code generation.
const PURE: &[&str] = &[
    "thinlto",
    "O0",
    "O1",
    "O2",
    "O3",
    "disable-verify",
    "whole-program-visibility",
    "basic-block-address-map",
    "basic-block-sections=labels",
    "basic-block-sections=none",
    "basic-block-sections=all",
    "-emulated-tls",
    "-function-sections",
    "-data-sections",
    "-function-sections=1",
    "-data-sections=1",
    "-function-sections=0",
    "-data-sections=0",
];
/// Option prefixes whose value only steers code generation or its threads.
/// The ThinLTO cache changes how long a link takes, never what it writes.
const PURE_PREFIXES: &[&str] = &[
    "mcpu=",
    "mattr=",
    "-mattr=",
    "jobs=",
    "cache-dir=",
    "cache-policy=",
    "lto-partitions=",
    "-debugger-tune=",
    "-float-abi=",
    "-code-model=",
];

/// `Some(None)` for an option that only steers code generation,
/// `Some(Some(path))` for one that also reads `path`, `None` otherwise.
pub fn classify(option: &str) -> Option<Option<&str>> {
    if PURE.contains(&option)
        || PURE_PREFIXES.iter().any(|prefix| option.starts_with(prefix))
        || matches!(bald_lto_control::Control::parse(option), Some(bald_lto_control::Control::UnifiedLto(_)))
    {
        return Some(None);
    }
    option.strip_prefix("sample-profile=").filter(|path| !path.is_empty()).map(Some)
}

#[cfg(test)]
mod tests {
    use super::classify;

    #[test]
    fn clang_options_are_pure_and_side_outputs_decline() {
        for option in ["mcpu=x86-64", "O2", "thinlto", "-function-sections=1", "cache-dir=/tmp/c", "jobs=4"] {
            assert_eq!(classify(option), Some(None), "{option}");
        }
        assert_eq!(classify("sample-profile=/p/a.prof"), Some(Some("/p/a.prof")));
        for option in [
            "save-temps",
            "bald-save-temps=all",
            "obj-path=/tmp/x.o",
            "emit-llvm",
            "bald-lld-emit-asm",
            "thinlto-index-only",
            "opt-remarks-filename=r.yaml",
            "dwo_dir=/tmp/d",
            "debug-pass-manager",
            "basic-block-sections=/tmp/list",
            "cs-profile-path=/p/cs.prof",
            "-pass-remarks=inline",
            "sample-profile=",
        ] {
            assert_eq!(classify(option), None, "{option}");
        }
    }
}
