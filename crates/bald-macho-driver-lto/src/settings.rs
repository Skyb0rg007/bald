//! What ld.lld's LTO options and ld64's cache pruning ask of Mach-O LTO.
//! Each is taken in the gold-plugin spelling `bald-lld-lto-options` gives
//! it; one Mach-O LTO cannot honor is refused, not dropped.

use anyhow::{Result, bail};
use bald_args_macho::MachoArgs;
use bald_llvm_lto_adapter::adapter::Options;

#[derive(Default)]
pub struct LtoSettings {
    /// Code generation and ThinLTO index controls for the helper.
    pub adapter: Options,
    /// `--thinlto-jobs`: ThinLTO's backend threads.
    pub threads: Option<usize>,
    /// LLVM options the plugin spelling passes on (`-basic-block-sections=`).
    pub backend: Vec<String>,
}

impl LtoSettings {
    /// Whether these need the resolution helper, which libLTO's C API (all
    /// Xcode's libLTO offers) cannot stand in for.
    pub fn need_helper(&self) -> bool {
        let options = &self.adapter;
        options.codegen_level.is_some()
            || options.partitions.is_some()
            || options.index_only
            || options.emit_imports
            || options.prefix_replace.is_some()
            || options.suffix_replace.is_some()
            || options.debug_pass_manager
            || options.save_temps
            || options.emit_llvm
    }
}

/// The settings `args` ask for, or why one cannot be honored.
pub fn settings(args: &MachoArgs) -> Result<LtoSettings> {
    let mut settings = LtoSettings::default();
    settings.adapter.codegen_level = args.lto_cgo;
    let mut policies = Vec::new();
    for (given, options) in &args.lld_lto {
        for option in options {
            let (key, value) = option.split_once('=').unwrap_or((option, ""));
            let adapter = &mut settings.adapter;
            match key {
                "thinlto-index-only" => {
                    adapter.index_only = true;
                    adapter.linked_objects = (!value.is_empty()).then(|| value.into());
                }
                "thinlto-emit-imports-files" => adapter.emit_imports = true,
                "thinlto-prefix-replace" => adapter.prefix_replace = Some(value.to_owned()),
                "thinlto-object-suffix-replace" => adapter.suffix_replace = Some(value.to_owned()),
                "debug-pass-manager" => adapter.debug_pass_manager = true,
                "disable-verify" => settings.backend.push("-disable-llvm-verifier".into()),
                "emit-llvm" => adapter.emit_llvm = true,
                "save-temps" => adapter.save_temps = true,
                "-mcpu" => {
                    settings.backend.retain(|arg| !arg.starts_with("-mcpu="));
                    settings.backend.push(option.clone());
                }
                "lto-partitions" => adapter.partitions = value.parse().ok(),
                "cache-policy" => policies.push(value),
                "jobs" if value == "all" => {
                    settings.threads = std::thread::available_parallelism().ok().map(Into::into)
                }
                "jobs" => settings.threads = value.parse().ok().filter(|&jobs| jobs > 0),
                // LLVM's own options, which the plugin passes to LLVM.
                _ if key.starts_with('-') => settings.backend.push(option.clone()),
                _ => bail!(
                    "{given} is not supported for Mach-O LTO by bald: {}",
                    unsupported(key)
                ),
            }
        }
    }
    if !policies.is_empty() {
        settings.adapter.cache_policy = Some(policies.join(":"));
    }
    Ok(settings)
}

/// Why Mach-O LTO cannot do what the plugin option `key` asks.
fn unsupported(key: &str) -> &'static str {
    match key {
        "emit-asm" => "ld64.lld does not take it either",
        "cache-dir" => "ld64 names the cache directory with -cache_path_lto",
        "obj-path" => "ld64 names the object file with -object_path_lto",
        "sample-profile" | "cs-profile-path" | "cs-profile-generate" => {
            "PGO is not driven by the linker"
        }
        "whole-program-visibility" => "LTO keeps the bitcode's own visibility",
        _ => "the LTO helper does not take it",
    }
}
