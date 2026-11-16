//! Let an unchanged relink reuse the output of an ELF link that ran LLVM's
//! gold plugin. The plugin's output cannot be patched, but it is a function
//! of what the link can see: the bitcode and other inputs (already in the
//! input ledger), the command line (already hashed), the plugin and the LLVM
//! runtime it loads, the files its options read and, for a plugin bald found
//! itself, what discovery looked at. This records the rest and marks the
//! cache null-only; anything it cannot account for vetoes reuse as before.
mod dynamic;
mod options;

use bald_args_elf::LinkArgs;
use bald_input_cache_state::{note_miss, veto_null};
use bald_input_load::InputContext;
use std::path::{Path, PathBuf};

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
    use std::os::unix::ffi::OsStrExt;
    let mut plugins = plugins.into_iter();
    let plugin = plugins.next()?;
    // GCC's plugin runs lto-wrapper and the compiler driver, whose inputs
    // this cannot see; a second plugin or a side output declines too.
    if plugins.next().is_some()
        || !args.elf.linking.plugins.is_empty()
        || Path::new(plugin).file_name()?.to_str()?.contains("lto_plugin")
        || args.elf.diagnostics.save_temps
        || args.common.time_trace.is_some()
        || args.common.chroot.is_some()
    {
        return None;
    }
    let reads =
        args.elf.linking.plugin_opts.iter().map(|option| options::classify(option)).collect::<Option<Vec<_>>>()?;
    let cache = context.cache_recorder();
    // A renamed input is a differently named module to the plugin.
    bald_input_cache_state::veto_rename(cache);
    // A full link after a toolchain change refreshes the whole ledger.
    bald_input_cache_state::mark_cache_stale(cache);
    let data = std::fs::read(plugin).ok()?;
    tool(context, Path::new(plugin));
    runtime(context, Path::new(plugin), &data)?;
    for path in reads.into_iter().flatten() {
        // Profiles are inputs: an unchanged rewrite keeps the output.
        bald_input_probe::record_file_probe(context, Path::new(path)).ok()?;
    }
    if args.elf.linking.plugin.is_none() {
        discovery(context)?;
    }
    note_miss(cache, Path::new(std::ffi::OsStr::from_bytes(bald_input_cache_notes::null_only::RAW)));
    Some(())
}

/// The pruning LLVM applies to a cache bald chose: a week unused, and at most
/// a tenth of the free space or 8 GiB. LLVM's own default may take three
/// quarters of the disk.
const THINLTO_CACHE_POLICY: &str = "cache-policy=prune_after=168h:cache_size=10%:cache_size_bytes=8g";

/// An `--incremental` link's ThinLTO cache beside its relink cache, unless
/// the command line names one: an edit then recompiles only the modules it
/// reaches, not all of them. GCC's plugin, index-only and emitting links
/// keep their options, and a directory that cannot be made means no cache.
pub fn thinlto_cache(context: &InputContext<'_>, options: &mut Vec<String>, gcc: bool) {
    let cache = context.cache_read();
    if gcc
        || !bald_input_cache_state::incremental_enabled(cache)
        || options.iter().any(|option| {
            option.starts_with("cache-dir=")
                || option.starts_with("thinlto-index-only")
                || matches!(option.as_str(), "emit-llvm" | "emit-asm" | "bald-lld-emit-asm" | "bald-lld-emit-llvm")
        })
    {
        return;
    }
    let Some(directory) = cache.cache_path().map(|path| bald_input_cache_io::side_file(path, ".thinlto")) else {
        return;
    };
    let (Ok(()), Some(name)) = (std::fs::create_dir_all(&directory), directory.to_str()) else {
        return;
    };
    options.push(format!("cache-dir={name}"));
    if !options.iter().any(|option| option.starts_with("cache-policy=")) {
        options.push(THINLTO_CACHE_POLICY.to_owned());
    }
}

/// The LLVM shared library the plugin loads, found as the dynamic loader
/// finds it: `DT_RPATH`, `LD_LIBRARY_PATH`, `DT_RUNPATH`, then the system
/// directories. Every system candidate is recorded, since the loader's cache
/// may choose any of them; a library found nowhere declines.
#[cfg(unix)]
fn runtime(context: &InputContext<'_>, plugin: &Path, data: &[u8]) -> Option<()> {
    use std::os::unix::ffi::OsStrExt;
    let dynamic = dynamic::read(data)?;
    let cache = context.cache_recorder();
    note_miss(cache, Path::new(&bald_input_cache_notes::environment::snapshot(&["LD_LIBRARY_PATH"])));
    let origin = plugin.parent()?.as_os_str().as_bytes();
    let mut runpath = Vec::new();
    for entry in &dynamic.runpath {
        let entry = replace(&replace(entry, b"${ORIGIN}", origin), b"$ORIGIN", origin);
        if entry.contains(&b'$') {
            return None;
        }
        runpath.push(PathBuf::from(std::ffi::OsStr::from_bytes(&entry)));
    }
    let environment: Vec<PathBuf> = std::env::var_os("LD_LIBRARY_PATH")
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
    for name in dynamic.needed.iter().filter(|name| name.windows(4).any(|w| w == b"LLVM")) {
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

/// A toolchain file, proved by its size and times alone: the recorded
/// digest matches no content, so any change to its times means a full link,
/// and neither this link nor its cache write reads the file. Whether it is
/// a regular file.
fn tool(context: &InputContext<'_>, path: &Path) -> bool {
    let cache = context.cache_recorder();
    let metadata = std::fs::metadata(context.resolve(path)).ok().filter(std::fs::Metadata::is_file);
    match (metadata, path.to_str()) {
        (Some(metadata), Some(name)) => {
            bald_input_cache_state::note_input_with_size(
                cache,
                name,
                bald_input_note::Bytes::Unproven(&[]),
                metadata.len(),
                bald_input_name::note_time(&metadata),
                bald_input_name::changed_recently(&metadata),
                Some(bald_input_fingerprint::UNKNOWN_CONTENT_HASH),
            );
            exclude(context, name);
            true
        }
        // Not a file, or a name the ledger cannot hold.
        (Some(_), None) => {
            veto_null(cache);
            false
        }
        (None, _) => {
            note_miss(cache, path);
            false
        }
    }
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
    note_miss(cache, Path::new(&bald_input_cache_notes::environment::snapshot(&["PATH"])));
    let path = std::env::var_os("PATH").unwrap_or_default();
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

/// A directory's exact entries, proved by enumerating it again.
fn listing(context: &InputContext<'_>, dir: &Path) -> Option<()> {
    let cache = context.cache_recorder();
    let Ok(listing) = bald_input_cache_notes::directory::read(&context.resolve(dir)) else {
        note_miss(cache, dir);
        return Some(());
    };
    // Zero: the directory changed while it was read.
    (listing.hash != 0).then_some(())?;
    bald_input_cache_state::note_input_with_size(
        cache,
        dir.to_str()?,
        bald_input_note::Bytes::Unproven(&[]),
        bald_input_cache_notes::directory::SIZE,
        listing.time,
        false,
        Some(listing.hash),
    );
    exclude(context, dir.to_str()?);
    Some(())
}

/// Leave a checked toolchain path out of a null relink's dependency file.
fn exclude(context: &InputContext<'_>, name: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = [bald_input_cache_notes::null_only::TOOL_RAW, name.as_bytes()].concat();
        note_miss(context.cache_recorder(), Path::new(std::ffi::OsStr::from_bytes(&raw)));
    }
    #[cfg(not(unix))]
    let _ = (context, name);
}

#[cfg(test)]
mod tests {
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
