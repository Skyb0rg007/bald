//! MinGW ld.lld has its own option table, separate from GNU PE and ELF.
use anyhow::{Result, bail};

pub fn handle(arg: &str, original: &str) -> Result<bool> {
    let name = arg.split('=').next().unwrap_or(arg);
    let original_name = original.split('=').next().unwrap_or(original);
    if matches!(
        name,
        "--start-group" | "--end-group" | "-(" | "-)" | "--full-shutdown"
    ) {
        return Ok(true);
    }
    let refused = |name| {
        matches!(
            name,
            "--defsym"
                | "--disable-large-address-aware"
                | "-M"
                | "--print-map"
                | "--allow-shlib-undefined"
                | "--no-isolation"
                | "--no-bind"
                | "--forceinteg"
                | "--wdmdriver"
                | "--exclude-libs"
                | "--trace"
                | "--trace-symbol"
                | "--Bshareable"
                | "--color-diagnostics"
                | "--no-color-diagnostics"
                | "--time-trace"
                | "--add-stdcall-alias"
        )
    };
    if refused(name) || refused(original_name) {
        bail!("unknown argument: {original}");
    }
    if let Some(option) = arg
        .strip_prefix("--plugin-opt=")
        .or_else(|| arg.strip_prefix("-plugin-opt="))
    {
        let known = option.starts_with('-')
            || option.ends_with("lto-wrapper")
            || matches!(
                option,
                "emit-asm" | "emit-llvm" | "disable-verify" | "save-temps" | "thinlto"
            )
            || [
                "O",
                "mcpu=",
                "jobs=",
                "cache-dir=",
                "cache-policy=",
                "lto-partitions=",
                "lto-wrapper=",
            ]
            .iter()
            .any(|prefix| option.starts_with(prefix));
        if !known {
            bail!("unknown plugin option '{option}'");
        }
    }
    Ok(false)
}
