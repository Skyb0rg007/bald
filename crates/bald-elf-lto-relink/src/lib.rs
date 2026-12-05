//! Let an unchanged relink reuse the output of an ELF link that ran an LTO
//! plugin, LLVM's gold plugin or GCC's. The plugin's output cannot be
//! patched, but it is a function of what the link can see: the IR and other
//! inputs (already in the input ledger), the command line (already hashed),
//! the plugin and the compiler it runs, the files its options read and, for
//! a plugin bald found itself, what discovery looked at. This records the
//! rest and marks the cache null-only; anything it cannot account for
//! vetoes reuse as before.
// Recording runs on Unix only; Windows links keep the vetoes.
#![cfg_attr(windows, allow(dead_code))]
mod gcc;
mod options;

use bald_args_elf::LinkArgs;
use bald_input_cache_state::{note_miss, veto_null};
use bald_input_load::InputContext;
use bald_toolchain_proof::{listing, tool};
use std::path::{Path, PathBuf};

/// Read the override where an ELF bitcode link would start discovery, and
/// bind cache reuse to that choice, including an unset variable.
pub fn llvm_plugin(context: &InputContext<'_>) -> Result<Option<String>, bald_env::EnvError> {
    let path = bald_env::llvm_plugin()?;
    let cache = context.cache_recorder();
    if cache.is_enabled() {
        bald_toolchain_proof::environment(context, &[bald_env::Var::LlvmPlugin]);
        if path.as_deref().is_some_and(|p| plugin_kind(Path::new(p)) != Some(false)) {
            // A renamed plugin may link successfully but lacks an LLVM dependency proof.
            veto_null(cache);
        }
    }
    Ok(path)
}

/// Record what the plugins loaded at `plugins` make the output depend on,
/// or veto null reuse when this link's plugin output is not reproducible.
pub fn record<'a>(context: &InputContext<'_>, args: &LinkArgs<'_, '_>, plugins: impl IntoIterator<Item = &'a str>) {
    let cache = context.cache_recorder();
    if cache.is_enabled() && recorded(context, args, plugins).is_none() {
        // External plugin output this proof cannot account for.
        veto_null(cache);
    }
}

#[cfg(not(unix))]
fn recorded<'a>(_: &InputContext<'_>, _: &LinkArgs<'_, '_>, _: impl IntoIterator<Item = &'a str>) -> Option<()> {
    None
}

#[cfg(unix)]
fn recorded<'a>(
    context: &InputContext<'_>,
    args: &LinkArgs<'_, '_>,
    plugins: impl IntoIterator<Item = &'a str>,
) -> Option<()> {
    let mut plugins = plugins.into_iter();
    let plugin = plugins.next()?;
    // A second plugin or a side output declines.
    // Only these compilers have a dependency contract this proof models.
    // An arbitrary ABI-compatible plugin can read other files or environment
    // variables, write side outputs, or require cleanup on every invocation.
    let gcc = plugin_kind(Path::new(plugin))?;
    if plugins.next().is_some()
        || !args.elf.linking.plugins.is_empty()
        || args.elf.diagnostics.save_temps
        || args.common.time_trace.is_some()
        || args.common.chroot.is_some()
    {
        return None;
    }
    let options = &args.elf.linking.plugin_opts;
    let (reads, wrapper) = if gcc {
        (Vec::new(), gcc::classify(options)?)
    } else {
        (options.iter().map(|option| options::classify(option)).collect::<Option<Vec<_>>>()?, None)
    };
    let cache = context.cache_recorder();
    // A renamed input is a differently named module to the plugin.
    bald_input_cache_state::veto_rename(cache);
    // A full link after a toolchain change refreshes the whole ledger.
    bald_input_cache_state::mark_cache_stale(cache);
    let data = std::fs::read(plugin).ok()?;
    tool(context, Path::new(plugin));
    if gcc {
        gcc::record(context, Path::new(plugin), wrapper)?;
    } else {
        runtime(context, Path::new(plugin), &data, |name| name.windows(4).any(|w| w == b"LLVM"))?;
        for path in reads.into_iter().flatten() {
            // Profiles are inputs: an unchanged rewrite keeps the output.
            bald_input_probe::record_file_probe(context, Path::new(path)).ok()?;
        }
        if args.elf.linking.plugin.is_none() && bald_env::llvm_plugin().ok()?.is_none() {
            discovery(context)?;
        }
    }
    bald_toolchain_proof::null_only(context);
    Some(())
}

/// The supported compiler by its installed name, including versioned shared
/// objects and symlink aliases. Unknown plugins cannot use a compiler's proof.
fn plugin_kind(path: &Path) -> Option<bool> {
    let named = |path: &Path| {
        let name = path.file_name()?.to_str()?;
        if name.starts_with("LLVMgold.") {
            Some(false)
        } else if name == "liblto_plugin.so" || name.starts_with("liblto_plugin.so.") {
            Some(true)
        } else {
            None
        }
    };
    named(path).or_else(|| named(&path.canonicalize().ok()?))
}

/// An `--incremental` link's compiler cache beside its relink cache, unless
/// the command line names one (see `bald_lto_cache_dir`): ThinLTO's for
/// LLVM's plugin, and for GCC's (`gcc`, its `lto-wrapper` proxy) GCC 15's
/// `-flto-incremental`. Index-only and emitting links keep their options.
pub fn thinlto_cache(
    context: &InputContext<'_>,
    options: &mut Vec<String>,
    gcc: Option<&mut bald_gcc_lto_route::GccLtoWrapper>,
) -> std::io::Result<()> {
    let cache = context.cache_read();
    if let Some(wrapper) = gcc {
        return gcc::incremental_cache(cache, wrapper);
    }
    let wants = bald_input_cache_state::incremental_enabled(cache)
        && !options.iter().any(|option| {
            option.starts_with("cache-dir=")
                || option.starts_with("thinlto-index-only")
                || matches!(option.as_str(), "emit-llvm" | "emit-asm")
                || matches!(
                    bald_lto_control::Control::parse(option),
                    Some(bald_lto_control::Control::EmitAsm | bald_lto_control::Control::EmitLlvm)
                )
        });
    let Some(name) = bald_lto_cache_dir::beside(wants, cache.cache_path()).and_then(|d| d.to_str().map(str::to_owned))
    else {
        return Ok(());
    };
    options.push(format!("cache-dir={name}"));
    if !options.iter().any(|option| option.starts_with("cache-policy=")) {
        options.push(format!("cache-policy={}", bald_lto_cache_dir::POLICY));
    }
    Ok(())
}

/// The shared libraries `binary` (a plugin, or GCC's compiler) loads whose
/// names `wanted` accepts, found as the dynamic loader finds them:
/// `DT_RPATH`, `LD_LIBRARY_PATH`, `DT_RUNPATH`, then the system directories.
/// Every system candidate is recorded, since the loader's cache may choose
/// any of them; a library found nowhere declines.
#[cfg(unix)]
fn runtime(context: &InputContext<'_>, binary: &Path, data: &[u8], wanted: impl Fn(&[u8]) -> bool) -> Option<()> {
    use std::os::unix::ffi::OsStrExt;
    let dynamic = bald_gcc_lto_discovery::dynamic::read(data)?;
    let cache = context.cache_recorder();
    note_miss(cache, Path::new(&bald_input_cache_notes::environment::snapshot(&[bald_env::Var::LdLibraryPath])));
    let origin = binary.parent()?.as_os_str().as_bytes();
    let mut runpath = Vec::new();
    for entry in &dynamic.runpath {
        let entry = replace(&replace(entry, b"${ORIGIN}", origin), b"$ORIGIN", origin);
        if entry.contains(&b'$') {
            return None;
        }
        runpath.push(PathBuf::from(std::ffi::OsStr::from_bytes(&entry)));
    }
    let environment: Vec<PathBuf> = bald_env::get(bald_env::Var::LdLibraryPath)
        .map(|value| std::env::split_paths(&value).filter(|dir| !dir.as_os_str().is_empty()).collect())
        .unwrap_or_default();
    let searched: Vec<&PathBuf> = if dynamic.rpath {
        runpath.iter().chain(&environment).collect()
    } else {
        environment.iter().chain(&runpath).collect()
    };
    let multiarch = format!("{}-linux-gnu", std::env::consts::ARCH);
    let system: Vec<PathBuf> = ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
        .into_iter()
        .map(PathBuf::from)
        .chain(["/lib", "/usr/lib"].into_iter().map(|dir| Path::new(dir).join(&multiarch)))
        .collect();
    for name in dynamic.needed.iter().filter(|name| wanted(name)) {
        let name = Path::new(std::ffi::OsStr::from_bytes(name));
        let mut found = false;
        for dir in &searched {
            let candidate = dir.join(name);
            if tool(context, &candidate) {
                found = true;
                break;
            }
        }
        if !found {
            for dir in &system {
                found |= tool(context, &dir.join(name));
            }
        }
        if !found {
            return None;
        }
    }
    Some(())
}

fn replace(text: &[u8], token: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.windows(token.len()).position(|window| window == token) {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(value);
        rest = &rest[at + token.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// What plugin discovery (`bald_gcc_lto_discovery::default_llvm_plugin`)
/// consults: `PATH` and the listing of each of its directories, the `clang`
/// and `cc` it runs, the installation containers and each installation's
/// plugin. A plugin newly placed earlier in that compiler's own search,
/// with the compiler unchanged, is not seen.
fn discovery(context: &InputContext<'_>) -> Option<()> {
    let cache = context.cache_recorder();
    note_miss(cache, Path::new(&bald_input_cache_notes::environment::snapshot(&[bald_env::Var::Path])));
    let path = bald_env::get(bald_env::Var::Path).unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    for dir in dirs.iter().chain(&bald_llvm_locate::standard_containers()) {
        listing(context, dir)?;
    }
    for name in ["clang", "cc"] {
        if let Some(found) = dirs.iter().map(|dir| dir.join(name)).find(|path| path.is_file()) {
            tool(context, &found);
        }
    }
    for install in bald_llvm_locate::installs(1) {
        tool(context, &install.root.join("lib/LLVMgold.so"));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_known_compilers_get_a_toolchain_proof() {
        use std::path::Path;
        assert_eq!(super::plugin_kind(Path::new("/not-installed/LLVMgold.so")), Some(false));
        assert_eq!(super::plugin_kind(Path::new("/not-installed/LLVMgold.so.19")), Some(false));
        assert_eq!(super::plugin_kind(Path::new("/not-installed/liblto_plugin.so")), Some(true));
        assert_eq!(super::plugin_kind(Path::new("/not-installed/liblto_plugin.so.0.0.0")), Some(true));
        for name in ["session.so", "custom_lto_plugin.so", "libLLVM-custom.so"] {
            assert_eq!(super::plugin_kind(&Path::new("/not-installed").join(name)), None, "{name}");
        }
    }

    #[test]
    fn the_marker_is_stored_as_recorded() {
        let raw = std::path::Path::new(std::str::from_utf8(bald_input_cache_notes::null_only::RAW).unwrap());
        let stored = bald_input_file_name::of_path(raw);
        assert!(bald_input_cache_notes::null_only::is_marker(&stored));
        let raw = [bald_input_cache_notes::null_only::TOOL_RAW, b"/usr/bin/clang"].concat();
        let stored = bald_input_file_name::of_path(std::path::Path::new(std::str::from_utf8(&raw).unwrap()));
        assert!(bald_input_cache_notes::null_only::is_reserved(&stored));
        assert_eq!(bald_input_cache_notes::null_only::tool(&stored).as_deref(), Some(&b"/usr/bin/clang"[..]));
    }
}
