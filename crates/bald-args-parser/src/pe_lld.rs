//! MinGW ld.lld has its own option table, separate from GNU PE and ELF.
use anyhow::{Result, bail};

#[derive(Default)]
pub enum BuildId {
    #[default]
    Implicit,
    Enabled,
    Disabled,
    Style(String),
}
impl BuildId {
    pub fn finish(self, default: bool, diagnostics: &bald_args_diagnostics::Diagnostics) -> bool {
        match self {
            Self::Implicit => default,
            Self::Enabled => true,
            Self::Disabled => false,
            Self::Style(style) => {
                diagnostics.warn(format_args!(
                    "unsupported build id hashing: {style}, using default hashing."
                ));
                true
            }
        }
    }
}

pub fn handle(arg: &str, original: &str, build_id: &mut BuildId) -> Result<bool> {
    if arg == "--build-id" {
        *build_id = BuildId::Enabled;
        return Ok(true);
    }
    if let Some(style) = arg.strip_prefix("--build-id=") {
        *build_id = if style == "none" {
            BuildId::Disabled
        } else {
            BuildId::Style(style.to_owned())
        };
        return Ok(true);
    }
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
