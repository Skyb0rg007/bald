//! ld.lld's LTO options, spelled as the LLVM gold plugin's (LLVMgold.so)
//! `-plugin-opt=` equivalents, which is how bald drives LLVM LTO. Build
//! systems written for lld pass these directly (`--thinlto-cache-dir=`,
//! `--lto-partitions=`); each becomes the plugin option that does the same.
//! An lld option the plugin has no counterpart for stays an error.

pub mod cache_policy;
#[cfg(unix)]
pub mod plugin;

use anyhow::{Result, bail};

// Resolve literal spans during compilation, retaining only integer records.
const fn span(text: &str, value: &str) -> (u16, u16) {
    let (text, value) = (text.as_bytes(), value.as_bytes());
    let mut start = 0;
    while start + value.len() <= text.len() {
        let mut i = 0;
        while i < value.len() && text[start + i] == value[i] {
            i += 1;
        }
        if i == value.len() {
            assert!(start + i <= u16::MAX as usize);
            return (start as u16, (start + i) as u16);
        }
        start += 1;
    }
    panic!("option mapping is absent from its name pool")
}

macro_rules! pairs {
    ($name:ident, [$(($key:literal, $value:literal $(,)?)),* $(,)?]) => {
        fn $name(name: &str) -> Option<&'static str> {
            const TEXT: &str = concat!($($value),*);
            let (start, end) = match name {
                $($key => { const SPAN: (u16, u16) = span(TEXT, $value); SPAN }),*
                _ => return None,
            };
            Some(&TEXT[usize::from(start)..usize::from(end)])
        }
    };
}
macro_rules! refused_pairs {
    ($name:ident, [$(($key:literal, $value:literal $(,)?)),* $(,)?]) => {
        fn $name(arg: &str) -> Option<&'static str> {
            const TEXT: &str = concat!($($value),*);
            $(if arg.strip_prefix($key).is_some_and(|rest| {
                rest.is_empty() || rest.starts_with('=') || $key.ends_with('=') || $key == "--lto-CGO"
            }) {
                const SPAN: (u16, u16) = span(TEXT, $value);
                return Some(&TEXT[usize::from(SPAN.0)..usize::from(SPAN.1)]);
            })*
            None
        }
    };
}

// Options taking a value, `--name=value` or `--name value`: lld's name and
// the plugin's.
pairs!(
    valued,
    [
        ("--lto-partitions", "lto-partitions="),
        ("--lto", "bald-unified-lto="),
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
    ]
);

// Flags: lld's name and the plugin's (empty for lld's default, which
// asks the plugin for nothing).
pairs!(
    flags,
    [
        ("--disable-verify", "disable-verify"),
        ("--lto-basic-block-address-map", "-basic-block-address-map"),
        ("--lto-emit-asm", "bald-lld-emit-asm"),
        ("--lto-emit-llvm", "emit-llvm"),
        ("--lto-cs-profile-generate", "cs-profile-generate"),
        ("--lto-debug-pass-manager", "debug-pass-manager"),
        ("--lto-whole-program-visibility", "whole-program-visibility"),
        ("--no-lto-whole-program-visibility", ""),
        ("--thinlto-index-only", "thinlto-index-only"),
        (
            "--thinlto-emit-index-files",
            "bald-thinlto-emit-index-files",
        ),
        ("--thinlto-emit-imports-files", "thinlto-emit-imports-files"),
        ("--opt-remarks-with-hotness", "opt-remarks-with-hotness"),
        ("--lto-pgo-warn-mismatch", ""),
        ("--no-lto-pgo-warn-mismatch", "-no-pgo-warn-mismatch"),
        (
            "--lto-unique-basic-block-section-names",
            "-unique-basic-block-section-names",
        ),
        ("--no-lto-unique-basic-block-section-names", ""),
    ]
);

// lld options with no plugin counterpart, and why.
refused_pairs!(
    refused_options,
    [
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
    ]
);

/// The plugin options `arg` stands for, or `None` when it is not one of
/// lld's LTO options. `next` reads a separate value.
pub fn plugin_options(
    arg: &str,
    next: &mut dyn FnMut() -> Result<String>,
) -> Result<Option<Vec<String>>> {
    let (lld, joined) = arg
        .split_once('=')
        .map_or((arg, None), |(name, value)| (name, Some(value)));
    if let Some(plugin) = valued(lld) {
        let value = match joined {
            Some(value) => value.to_owned(),
            None => next()?,
        };
        let Some(value) = check_value(lld, value)? else {
            return Ok(Some(Vec::new()));
        };
        if lld == "--thinlto-prefix-replace" {
            let fields: Vec<_> = value.split(';').collect();
            anyhow::ensure!(
                matches!(fields.len(), 2 | 3),
                "{lld} expects 'old;new' or 'old;new;native' format"
            );
            let mut options = vec![format!("{plugin}{};{}", fields[0], fields[1])];
            if fields.len() == 3 {
                options.push(format!("bald-thinlto-native-prefix={value}"));
            }
            return Ok(Some(options));
        }
        return Ok(Some(vec![format!("{plugin}{value}")]));
    }
    // `--thinlto-index-only=FILE` names the file the index list goes to.
    if let Some(file) = arg.strip_prefix("--thinlto-index-only=") {
        return Ok(Some(vec![format!("thinlto-index-only={file}")]));
    }
    if let Some(plugin) = flags(arg) {
        let options = if plugin.is_empty() {
            Vec::new()
        } else {
            vec![plugin.to_string()]
        };
        return Ok(Some(options));
    }
    // `--lto-CGO` carries its level joined, `--lto=` its mode.
    if let Some(why) = refused_options(arg) {
        bail!("{arg} is not implemented: {why}");
    }
    Ok(None)
}

/// lld checks these values as it reads the command line, with or without
/// IR inputs to use them on; so does bald, with lld's messages. The value
/// to pass on: a count in decimal, as lld read it, or `None` for lld's
/// default, which asks the plugin for nothing.
fn check_value(lld: &str, value: String) -> Result<Option<String>> {
    match lld {
        "--lto" if !matches!(value.as_str(), "full" | "thin") => {
            bail!("unknown LTO mode: {value}");
        }
        // lld reads both counts in radix 10 (`getAsInteger(10, ...)`): no
        // `0x`, and a leading zero is not octal.
        "--lto-partitions" => return lto_partitions(&value).map(|count| Some(count.to_string())),
        // An empty count is lld's default; a job count is 32 bits.
        "--thinlto-jobs" if value.is_empty() => return Ok(None),
        "--thinlto-jobs" if value != "all" => {
            match decimal(&value).filter(|&jobs| u32::try_from(jobs).is_ok()) {
                Some(jobs) => return Ok(Some(jobs.to_string())),
                None => bail!("{lld}: invalid job count: {value}"),
            }
        }
        "--thinlto-cache-policy" => {
            cache_policy::check(value.split(':').filter(|entry| !entry.is_empty()))
                .map_err(|why| anyhow::anyhow!("{lld}: invalid cache policy: {why}"))?
        }
        _ => {}
    }
    Ok(Some(value))
}

/// The most code-generation partitions bald asks LLVM for. LLVM's LTO
/// keeps a slot per partition and splits the module that many ways, so
/// ld.lld 23 given `--lto-partitions=4294967295` (or `-1`) tries to
/// allocate hundreds of GB; past a module's global count more partitions
/// are empty, so bald passes this many instead.
pub const MAX_LTO_PARTITIONS: u32 = 1024;

/// `--lto-partitions`, read as ld.lld and wasm-ld 23 read it: a signed
/// 64-bit decimal (`args::getInteger`) kept in 32 bits, so `4294967296` is
/// 0 and refused, and `-1` is 4294967295. The count to pass on is at most
/// [`MAX_LTO_PARTITIONS`].
pub fn lto_partitions(value: &str) -> Result<u32> {
    const NAME: &str = "--lto-partitions";
    let count = (!value.starts_with('+'))
        .then(|| value.parse::<i64>().ok())
        .flatten();
    let Some(count) = count else {
        bail!("{NAME}={value}: number expected, but got '{value}'");
    };
    // Truncated to 32 bits, as lld's `unsigned` field keeps it.
    match count as u32 {
        0 => bail!("{NAME}: number of threads must be > 0"),
        count => Ok(count.min(MAX_LTO_PARTITIONS)),
    }
}

/// An unsigned decimal integer, as LLVM's `getAsInteger(10, ...)` reads one.
fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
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
    fn index_options_preserve_native_prefix_as_host_metadata() {
        assert_eq!(
            map(&["--thinlto-prefix-replace=old;new;native"])
                .unwrap()
                .unwrap(),
            [
                "thinlto-prefix-replace=old;new",
                "bald-thinlto-native-prefix=old;new;native"
            ]
        );
        assert_eq!(
            map(&["--thinlto-prefix-replace=old;new"]).unwrap().unwrap(),
            ["thinlto-prefix-replace=old;new"]
        );
        assert!(map(&["--thinlto-prefix-replace=old"]).is_err());
        assert!(map(&["--thinlto-prefix-replace=a;b;c;d"]).is_err());
        assert_eq!(
            map(&["--thinlto-emit-index-files"]).unwrap().unwrap(),
            ["bald-thinlto-emit-index-files"]
        );
    }

    #[test]
    fn values_are_checked_as_lld_checks_them() {
        let error = |args: &[&str]| map(args).unwrap_err().to_string();
        assert_eq!(
            error(&["--lto-partitions=x"]),
            "--lto-partitions=x: number expected, but got 'x'"
        );
        assert_eq!(
            error(&["--lto-partitions", "0"]),
            "--lto-partitions: number of threads must be > 0"
        );
        assert_eq!(
            error(&["--thinlto-jobs=x"]),
            "--thinlto-jobs: invalid job count: x"
        );
        assert_eq!(
            error(&["--thinlto-cache-policy=x"]),
            "--thinlto-cache-policy: invalid cache policy: Unknown key: 'x'"
        );
        assert!(map(&["--thinlto-cache-policy=prune_interval=1x"]).is_err());
        assert!(map(&["--thinlto-cache-policy=cache_size=101%"]).is_err());
        assert!(map(&["--thinlto-cache-policy=:cache_size=0%::"]).is_ok());
        // Radix 10, as lld 18 reads both counts.
        for bad in [
            "--thinlto-jobs=0x10",
            "--thinlto-jobs=4294967296",
            "--lto-partitions=0x10",
            "--lto-partitions=4294967296",
            "--lto-partitions=-0",
            "--lto-partitions=+5",
            "--lto-partitions=9223372036854775808",
            "--lto-partitions=-9223372036854775808",
        ] {
            assert!(map(&[bad]).is_err(), "{bad}");
        }
        for good in [
            "--thinlto-jobs=0",
            "--thinlto-jobs=08",
            "--thinlto-jobs=all",
            "--lto-partitions=08",
            "--thinlto-cache-policy=",
            "--thinlto-cache-policy=prune_interval=1h:cache_size=50%:cache_size_bytes=4g",
            "--thinlto-cache-policy=prune_after=30s:cache_size_files=100",
        ] {
            assert!(map(&[good]).is_ok(), "{good}");
        }
    }

    #[test]
    fn lld_options_become_plugin_options() {
        assert_eq!(
            map(&["--lto-basic-block-address-map"]).unwrap().unwrap(),
            ["-basic-block-address-map"]
        );
        assert_eq!(map(&["--thinlto-jobs=4"]).unwrap().unwrap(), ["jobs=4"]);
        // LLVMgold's own name; LLVM has no `-disable-llvm-verifier` option.
        assert_eq!(
            map(&["--disable-verify"]).unwrap().unwrap(),
            ["disable-verify"]
        );
        assert_eq!(
            map(&["--thinlto-cache-dir", "/c"]).unwrap().unwrap(),
            ["cache-dir=/c"]
        );
        assert_eq!(
            map(&["--lto-partitions=8"]).unwrap().unwrap(),
            ["lto-partitions=8"]
        );
        // Counts pass on as lld read them; an empty job count is lld's
        // default, which asks the plugin for nothing.
        assert_eq!(
            map(&["--lto-partitions=010"]).unwrap().unwrap(),
            ["lto-partitions=10"]
        );
        assert_eq!(map(&["--thinlto-jobs=08"]).unwrap().unwrap(), ["jobs=8"]);
        // Kept in 32 bits as lld keeps it, and capped.
        for (count, passed) in [
            ("4294967297", "1"),
            ("-4294967295", "1"),
            ("1024", "1024"),
            ("1025", "1024"),
            ("-1", "1024"),
            ("9223372036854775807", "1024"),
        ] {
            let option = format!("--lto-partitions={count}");
            let expected = format!("lto-partitions={passed}");
            assert_eq!(map(&[&option]).unwrap().unwrap(), [expected]);
        }
        assert!(map(&["--thinlto-jobs="]).unwrap().unwrap().is_empty());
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
        assert_eq!(
            map(&["--lto=thin"]).unwrap().unwrap(),
            ["bald-unified-lto=thin"]
        );
        assert_eq!(
            map(&["--lto=full"]).unwrap().unwrap(),
            ["bald-unified-lto=full"]
        );
        assert!(map(&["--lto=invalid"]).is_err());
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
