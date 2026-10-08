//! ld.lld's LTO options, spelled as the LLVM gold plugin's (LLVMgold.so)
//! `-plugin-opt=` equivalents, which is how bald drives LLVM LTO. Build
//! systems written for lld pass these directly (`--thinlto-cache-dir=`,
//! `--lto-partitions=`); each becomes the plugin option that does the same.
//! An lld option the plugin has no counterpart for stays an error.

use anyhow::{Result, bail};

/// Options taking a value, `--name=value` or `--name value`: lld's name and
/// the plugin's.
const VALUED: &[(&str, &str)] = &[
    ("--lto-partitions", "lto-partitions="),
    ("--thinlto-jobs", "jobs="),
    ("--thinlto-cache-dir", "cache-dir="),
    ("--thinlto-cache-policy", "cache-policy="),
    ("--lto-obj-path", "obj-path="),
    ("--lto-sample-profile", "sample-profile="),
    ("--lto-cs-profile-file", "cs-profile-path="),
    ("--thinlto-prefix-replace", "thinlto-prefix-replace="),
    (
        "--thinlto-object-suffix-replace",
        "thinlto-object-suffix-replace=",
    ),
    ("--opt-remarks-filename", "opt-remarks-filename="),
    ("--opt-remarks-passes", "opt-remarks-passes="),
    ("--opt-remarks-format", "opt-remarks-format="),
    (
        "--opt-remarks-hotness-threshold",
        "opt-remarks-hotness-threshold=",
    ),
    // LLVM's own codegen options, which the plugin passes to LLVM.
    ("--lto-basic-block-sections", "-basic-block-sections="),
];

/// Flags: lld's name and the plugin's (empty for lld's default, which
/// asks the plugin for nothing).
const FLAGS: &[(&str, &str)] = &[
    ("--lto-emit-asm", "emit-asm"),
    ("--lto-emit-llvm", "emit-llvm"),
    ("--lto-cs-profile-generate", "cs-profile-generate"),
    ("--lto-debug-pass-manager", "debug-pass-manager"),
    ("--lto-whole-program-visibility", "whole-program-visibility"),
    ("--no-lto-whole-program-visibility", ""),
    ("--thinlto-index-only", "thinlto-index-only"),
    ("--thinlto-emit-imports-files", "thinlto-emit-imports-files"),
    ("--opt-remarks-with-hotness", "opt-remarks-with-hotness"),
    ("--lto-pgo-warn-mismatch", ""),
    ("--no-lto-pgo-warn-mismatch", "-no-pgo-warn-mismatch"),
    (
        "--lto-unique-basic-block-section-names",
        "-unique-basic-block-section-names",
    ),
    ("--no-lto-unique-basic-block-section-names", ""),
];

/// lld options with no plugin counterpart, and why.
const REFUSED: &[(&str, &str)] = &[
    (
        "--lto-CGO",
        "the LLVM gold plugin derives the code-generation level from --lto-O",
    ),
    (
        "--lto-newpm-passes",
        "the LLVM gold plugin runs its own pass pipeline",
    ),
    (
        "--lto-aa-pipeline",
        "the LLVM gold plugin runs its own pass pipeline",
    ),
    (
        "--lto-known-safe-vtables",
        "it is ld.lld's own devirtualization check",
    ),
    (
        "--lto-validate-all-vtables-have-type-infos",
        "it is ld.lld's own devirtualization check",
    ),
    (
        "--no-lto-validate-all-vtables-have-type-infos",
        "it is ld.lld's own devirtualization check",
    ),
    (
        "--thinlto-single-module",
        "the LLVM gold plugin compiles every module",
    ),
    (
        "--load-pass-plugin",
        "the LLVM gold plugin loads no pass plugins",
    ),
    ("--lto=", "the LLVM gold plugin has no unified-LTO mode"),
    (
        "--thinlto-distributor",
        "the LLVM gold plugin has no distributed ThinLTO backend",
    ),
    (
        "--thinlto-distributor-arg",
        "the LLVM gold plugin has no distributed ThinLTO backend",
    ),
    (
        "--thinlto-remote-compiler",
        "the LLVM gold plugin has no distributed ThinLTO backend",
    ),
    (
        "--thinlto-remote-compiler-arg",
        "the LLVM gold plugin has no distributed ThinLTO backend",
    ),
    (
        "--thinlto-remote-compiler-prepend-arg",
        "the LLVM gold plugin has no distributed ThinLTO backend",
    ),
];

/// The plugin options `arg` stands for, or `None` when it is not one of
/// lld's LTO options. `next` reads a separate value.
pub fn plugin_options(
    arg: &str,
    next: &mut dyn FnMut() -> Result<String>,
) -> Result<Option<Vec<String>>> {
    for &(lld, plugin) in VALUED {
        let value = if arg == lld {
            next()?
        } else if let Some(value) = arg
            .strip_prefix(lld)
            .and_then(|rest| rest.strip_prefix('='))
        {
            value.to_string()
        } else {
            continue;
        };
        return Ok(Some(vec![format!("{plugin}{value}")]));
    }
    // `--thinlto-index-only=FILE` names the file the index list goes to.
    if let Some(file) = arg.strip_prefix("--thinlto-index-only=") {
        return Ok(Some(vec![format!("thinlto-index-only={file}")]));
    }
    if let Some(&(_, plugin)) = FLAGS.iter().find(|&&(lld, _)| lld == arg) {
        let options = if plugin.is_empty() {
            Vec::new()
        } else {
            vec![plugin.to_string()]
        };
        return Ok(Some(options));
    }
    // `--lto-CGO` carries its level joined, `--lto=` its mode.
    let refused = |lld: &str| {
        arg.strip_prefix(lld).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with('=') || lld.ends_with('=') || lld == "--lto-CGO"
        })
    };
    if let Some(&(_, why)) = REFUSED.iter().find(|&&(lld, _)| refused(lld)) {
        bail!("{arg} is not implemented: {why}");
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::plugin_options;

    fn map(args: &[&str]) -> anyhow::Result<Option<Vec<String>>> {
        let mut rest = args[1..].iter();
        plugin_options(args[0], &mut || {
            rest.next()
                .map(|value| value.to_string())
                .ok_or_else(|| anyhow::anyhow!("missing value"))
        })
    }

    #[test]
    fn lld_options_become_plugin_options() {
        assert_eq!(map(&["--thinlto-jobs=4"]).unwrap().unwrap(), ["jobs=4"]);
        assert_eq!(
            map(&["--thinlto-cache-dir", "/c"]).unwrap().unwrap(),
            ["cache-dir=/c"]
        );
        assert_eq!(
            map(&["--lto-partitions=8"]).unwrap().unwrap(),
            ["lto-partitions=8"]
        );
        assert_eq!(
            map(&["--lto-whole-program-visibility"]).unwrap().unwrap(),
            ["whole-program-visibility"]
        );
        assert!(
            map(&["--no-lto-whole-program-visibility"])
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            map(&["--thinlto-index-only=list"]).unwrap().unwrap(),
            ["thinlto-index-only=list"]
        );
        assert!(map(&["--lto-CGO2"]).is_err());
        assert!(map(&["--lto=thin"]).is_err());
        let distributed = map(&["--thinlto-distributor=/usr/bin/distribute"]).unwrap_err();
        assert!(
            distributed
                .to_string()
                .starts_with("--thinlto-distributor=/usr/bin/distribute is not implemented")
        );
        assert!(map(&["--thinlto-remote-compiler-arg=-O2"]).is_err());
        assert!(map(&["--lto-O2"]).unwrap().is_none());
        assert!(map(&["--gc-sections"]).unwrap().is_none());
    }
}
