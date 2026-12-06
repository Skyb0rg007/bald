use bald_elf_types::Arch;
use bald_input_cache_notes::directory::Listing;
use bald_input_file_name::restore;
use bald_input_load::{InputContext, mmap_input};
use bald_posix_glob::matches;
use std::path::{Path, PathBuf};
/// Decode retained option spellings before splitting: native path components
/// can contain bytes that never form a Unicode string.
pub(crate) fn option_lists(values: &[String], sysroot: &str) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for value in values {
        out.extend(native_list(&restore(value.as_bytes()), sysroot)?);
    }
    Ok(out)
}
/// GNU ld splits host directory lists (`-rpath-link`, `LD_LIBRARY_PATH`) at
/// the host's path separator: `;` on Windows, where `C:` holds a colon.
pub(crate) const HOST_LIST_SEPARATOR: u8 = if cfg!(windows) { b';' } else { b':' };
/// `-rpath-link` directories: host paths, split at the host's separator.
pub(crate) fn host_option_lists(values: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for value in values {
        out.extend(split_list(&restore(value.as_bytes()), "", HOST_LIST_SEPARATOR)?);
    }
    Ok(out)
}
/// Target (ELF loader) paths: `/x` is absolute on every host, so these
/// check `has_root`, which Windows also reports for a drive-less `/x`.
pub(crate) fn native_list(value: &[u8], sysroot: &str) -> anyhow::Result<Vec<PathBuf>> {
    split_list(value, sysroot, b':')
}
fn split_list(value: &[u8], sysroot: &str, separator: u8) -> anyhow::Result<Vec<PathBuf>> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(|&byte| byte == separator)
        .map(|entry| {
            let path = bald_script_text::native_path(entry).map_err(anyhow::Error::msg)?;
            Ok(if !sysroot.is_empty() && path.has_root() {
                Path::new(sysroot).join(path.strip_prefix("/").unwrap_or(&path))
            } else {
                path
            })
        })
        .collect()
}
/// The default script's `SEARCH_DIR`s of a Debian-style GNU ld for `arch`,
/// with `=` replaced by the sysroot: the multiarch directories, the
/// `lib<suffix>` ones, the plain ones, then the tool directory.
pub(crate) fn default_dirs(arch: Arch, sysroot: &str) -> Vec<String> {
    bald_args_gnu_defaults::search_paths(arch, sysroot)
}
/// Whether GNU ld for `arch` would be a native linker on this host, which
/// is what lets it search `LD_RUN_PATH` and `LD_LIBRARY_PATH`.
#[expect(clippy::wildcard_enum_match_arm)]
pub(crate) fn native(arch: Arch) -> bool {
    cfg!(target_os = "linux")
        && match arch {
            Arch::X86_64 | Arch::X86 => cfg!(target_arch = "x86_64") || cfg!(target_arch = "x86"),
            Arch::Aarch64 => cfg!(all(target_arch = "aarch64", target_endian = "little")),
            Arch::Riscv64 => cfg!(target_arch = "riscv64"),
            Arch::Arm => cfg!(target_arch = "arm"),
            Arch::LoongArch64 => cfg!(target_arch = "loongarch64"),
            Arch::Ppc64 => cfg!(all(target_arch = "powerpc64", target_endian = "little")),
            Arch::Ppc64Be => cfg!(all(target_arch = "powerpc64", target_endian = "big", target_env = "musl")),
            Arch::S390x => cfg!(target_arch = "s390x"),
            _ => false,
        }
}
/// Read GNU's indirect-dependency configuration in encounter order. Native
/// paths stay native through sysroot prefixing and the dependency search.
pub(crate) fn ld_so_conf(context: &InputContext<'_>, sysroot: &str) -> anyhow::Result<Vec<PathBuf>> {
    configuration(context, sysroot, &mut |_| {})
}
/// The files successfully read as dependency-search configuration, including
/// globbed and nested includes. They are dependencies, never linked objects.
pub fn configuration_files(context: &InputContext<'_>, sysroot: &str) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    configuration(context, sysroot, &mut |path| files.push(path.to_owned()))?;
    Ok(files)
}
fn configuration(
    context: &InputContext<'_>,
    sysroot: &str,
    visit: &mut impl FnMut(&Path),
) -> anyhow::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let mut budget = 65536usize;
    if !parse_conf(context, Path::new(&format!("{sysroot}/usr/etc/ld.so.conf")), &mut dirs, 0, &mut budget, visit)? {
        parse_conf(context, Path::new(&format!("{sysroot}/etc/ld.so.conf")), &mut dirs, 0, &mut budget, visit)?;
    }
    Ok(dirs
        .into_iter()
        .map(|dir| {
            if !sysroot.is_empty() && dir.has_root() {
                Path::new(sysroot).join(dir.strip_prefix("/").unwrap_or(&dir))
            } else {
                dir
            }
        })
        .collect())
}
fn spend(budget: &mut usize) -> anyhow::Result<()> {
    *budget =
        budget.checked_sub(1).ok_or_else(|| anyhow::anyhow!("ld.so.conf include expansion exceeds 65536 paths"))?;
    Ok(())
}
fn parse_conf(
    context: &InputContext<'_>,
    filename: &Path,
    dirs: &mut Vec<PathBuf>,
    depth: usize,
    budget: &mut usize,
    visit: &mut impl FnMut(&Path),
) -> anyhow::Result<bool> {
    if depth > 128 {
        anyhow::bail!("ld.so.conf includes exceed 128 levels at {}", filename.display());
    }
    spend(budget)?;
    note_native(context, filename);
    let Ok(data) = mmap_input(context, filename) else {
        bald_input_cache_state::note_miss(context.cache_recorder(), filename);
        return Ok(false);
    };
    visit(filename);
    for line in data.split(|&b| b == b'\n') {
        let line = line.split(|&b| b == b'#').next().unwrap_or_default();
        let line = line.trim_ascii_start();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"include")
            && rest.first().is_some_and(u8::is_ascii_whitespace)
        {
            for pattern in rest.split(u8::is_ascii_whitespace).filter(|word| !word.is_empty()) {
                include(context, filename, pattern, dirs, depth + 1, budget, visit)?;
            }
            continue;
        }
        let end = line.iter().position(|b| *b == b'=' || b.is_ascii_whitespace()).unwrap_or(line.len());
        for dir in line[..end].split(|&b| b == b':') {
            let end = dir.iter().rposition(|&b| b != b'/').map_or(0, |at| at + 1);
            dirs.push(bald_script_text::native_path(&dir[..end]).map_err(anyhow::Error::msg)?);
        }
    }
    Ok(true)
}
fn include(
    context: &InputContext<'_>,
    filename: &Path,
    pattern: &[u8],
    dirs: &mut Vec<PathBuf>,
    depth: usize,
    budget: &mut usize,
    visit: &mut impl FnMut(&Path),
) -> anyhow::Result<()> {
    let native = bald_script_text::native_path(pattern).map_err(anyhow::Error::msg)?;
    // Only the pattern as written is a glob: the including file's directory
    // (a native, possibly backslashed host path on Windows) is its base.
    let base = if native.has_root() { Path::new("") } else { filename.parent().unwrap_or(Path::new("")) };
    if !native.as_os_str().as_encoded_bytes().iter().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\')) {
        parse_conf(context, &base.join(native), dirs, depth, budget, visit)?;
        return Ok(());
    }
    for file in expand(context, base, &native, budget)? {
        parse_conf(context, &file, dirs, depth, budget, visit)?;
    }
    Ok(())
}
fn expand(context: &InputContext<'_>, base: &Path, pattern: &Path, budget: &mut usize) -> anyhow::Result<Vec<PathBuf>> {
    let mut paths = vec![if pattern.has_root() { PathBuf::from("/") } else { base.to_owned() }];
    let bytes = pattern.as_os_str().as_encoded_bytes();
    for part in bytes.split(|&b| b == b'/').filter(|part| !part.is_empty()) {
        // An escaped separator is still a separator in glob(3).
        let part = part
            .strip_suffix(b"\\")
            .filter(|_| {
                part.as_ptr_range().end != bytes.as_ptr_range().end
                    && part.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
            })
            .unwrap_or(part);
        let wildcard = part.iter().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'));
        let mut next = Vec::new();
        for base in paths {
            if wildcard {
                let dir = if base.as_os_str().is_empty() { Path::new(".") } else { &base };
                note_native(context, dir);
                let Ok(listing) = bald_input_cache_notes::directory::read(&context.resolve(dir)) else {
                    bald_input_cache_state::note_miss(context.cache_recorder(), dir);
                    continue;
                };
                note_listing(context, dir, &listing);
                for name in listing.names {
                    if matches(part, name.as_encoded_bytes())? {
                        spend(budget)?;
                        next.push(base.join(name));
                    }
                }
            } else {
                next.push(base.join(bald_script_text::native_path(part).map_err(anyhow::Error::msg)?));
            }
        }
        paths = next;
    }
    paths.sort();
    Ok(paths)
}
/// String-only cache proofs cannot certify native byte paths. The existing
/// input-reader sentinel forces a fresh link instead of proving a lossy alias.
pub(super) fn note_native(context: &InputContext<'_>, path: &Path) {
    if path.to_str().is_none() && context.cache_recorder().is_enabled() {
        bald_input_cache_state::note_input(
            context.cache_recorder(),
            "\0non-UTF8 ld.so.conf path",
            &[],
            bald_input_name::NoteTime { mtime_ns: 0, stamp: 0 },
            false,
            None,
        );
    }
}
/// Record the exact enumeration, including empty intermediate directories.
fn note_listing(context: &InputContext<'_>, path: &Path, listing: &Listing) {
    let cache = context.cache_recorder();
    if !cache.is_enabled() {
        return;
    }
    let Some(path) = path.to_str() else {
        bald_input_cache_state::veto_null(cache);
        return;
    };
    let size = bald_input_cache_notes::directory::SIZE;
    let changed = context.cache_read().with_recorded_inputs(|notes| {
        notes.iter().any(|note| {
            note.path == path && (note.size != size || note.content_hash.unwrap_or_else(|| 0) != listing.hash)
        })
    });
    if changed || listing.hash == 0 {
        bald_input_cache_state::veto_null(cache);
    }
    bald_input_cache_state::note_input_with_size(
        cache,
        path,
        bald_input_note::Bytes::Unproven(&[]),
        size,
        listing.time,
        false,
        Some(listing.hash),
    );
}
/// Replace loader tokens only when present; ordinary candidate paths retain
/// their existing allocation. Raw origin directories never pass through UTF-8.
pub(crate) fn expand_native(mut filename: PathBuf, origin: impl Fn() -> PathBuf, lib: &str) -> anyhow::Result<PathBuf> {
    let mut offset = 0;
    while let Some(at) = filename.as_os_str().as_encoded_bytes()[offset..].iter().position(|&b| b == b'$') {
        let bytes = filename.as_os_str().as_encoded_bytes();
        let var = offset + at;
        let end = bytes[var..].iter().position(|&b| b == b'/').map_or(bytes.len(), |at| var + at);
        let token = bytes[var + 1..end].strip_prefix(b"{").unwrap_or(&bytes[var + 1..end]);
        let replacement = match token {
            b"ORIGIN" | b"ORIGIN}" => origin(),
            b"LIB" | b"LIB}" => lib.into(),
            _ => {
                offset = var + 1;
                continue;
            }
        };
        let replacement = replacement.as_os_str().as_encoded_bytes();
        let mut out = Vec::with_capacity(bytes.len() + replacement.len());
        out.extend_from_slice(&bytes[..var]);
        out.extend_from_slice(replacement);
        out.extend_from_slice(&bytes[end..]);
        offset = var + replacement.len() + usize::from(end < bytes.len());
        filename = bald_script_text::native_path(&out).map_err(anyhow::Error::msg)?;
    }
    Ok(filename)
}
#[cfg(test)]
mod tests {
    use super::{expand_native, matches, native_list};
    #[test]
    fn tokens_expand_as_ldelf_does() {
        for (input, expected) in [
            ("$ORIGIN/libx.so", "/o/libx.so"),
            ("${ORIGIN}/../libx.so", "/o/../libx.so"),
            ("/a/$LIB/libx.so", "/a/lib64/libx.so"),
            ("/a/$PLATFORM/libx.so", "/a/$PLATFORM/libx.so"),
            ("$ORIGIN", "/o"),
        ] {
            assert_eq!(expand_native(input.into(), || "/o".into(), "lib64").unwrap(), std::path::Path::new(expected));
        }
    }
    #[test]
    fn sysroot_prefixes_absolute_entries() {
        assert_eq!(native_list(b"/a:b:/c", "/s").unwrap(), ["/s/a", "b", "/s/c"].map(std::path::PathBuf::from));
        assert_eq!(native_list(b"/a", "").unwrap(), [std::path::PathBuf::from("/a")]);
        // Host lists keep a drive letter's colon on Windows.
        let host = if cfg!(windows) { &br"C:\a;D:\b"[..] } else { &b"/a:/b"[..] };
        let expected = if cfg!(windows) { [r"C:\a", r"D:\b"] } else { ["/a", "/b"] };
        assert_eq!(
            super::split_list(host, "", super::HOST_LIST_SEPARATOR).unwrap(),
            expected.map(std::path::PathBuf::from)
        );
    }
    #[test]
    fn globs_match_like_fnmatch() {
        assert!(matches(b"*.conf", b"libc.conf").unwrap());
        assert!(!matches(b"*.conf", b"libc.conf~").unwrap());
        assert!(matches(b"a?c*", b"abcdef").unwrap());
        assert!(!matches(b"a?c", b"ac").unwrap());
        assert!(matches(b"[[:alpha:]]", b"a").unwrap());
        assert!(matches(b"[^z]", b"a").unwrap());
        assert!(!matches(b"*", b".hidden").unwrap());
        assert!(matches(b"\\.hidden", b".hidden").unwrap());
    }
    #[test]
    fn component_globs_record_empty_intermediate_directories_and_sort() {
        use bald_input_cache_state::{CacheHandles, open_for_output};
        use bald_input_load::InputContext;
        use bald_input_storage::LinkStorage;
        use std::path::Path;
        let root = tempfile::tempdir().unwrap();
        for dir in ["sys/etc/conf.b", "sys/etc/conf.a"] {
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        std::fs::write(root.path().join("sys/etc/ld.so.conf"), b"include conf.*/[a-z].conf\n").unwrap();
        std::fs::write(root.path().join("sys/etc/conf.b/b.conf"), b"/beta\n").unwrap();
        // A similarly named ordinary input outside the include expansion
        // must never be classified as loader configuration by its name.
        std::fs::write(root.path().join("sys/b.conf"), b"/ordinary\n").unwrap();
        let storage = LinkStorage::new();
        let session = open_for_output(
            &storage,
            &bald_env::CacheMode::Path(root.path().join("cache")),
            &root.path().join("out"),
            1,
            1,
            1,
            true,
        );
        let handles = CacheHandles::new(session.as_ref());
        let context =
            InputContext::new(&storage, handles.recorder(), false, false, None).with_chroot(Some(root.path()));
        assert_eq!(super::ld_so_conf(&context, "/sys").unwrap(), [Path::new("/sys/beta")]);
        assert_eq!(
            super::configuration_files(&context, "/sys").unwrap(),
            [Path::new("/sys/etc/ld.so.conf"), Path::new("/sys/etc/conf.b/b.conf")]
        );
        let notes = handles.recorder().read().recorded_inputs();
        for dir in ["/sys/etc", "/sys/etc/conf.a", "/sys/etc/conf.b"] {
            // Path-wise: a Windows host joins listed names with `\\`.
            assert!(notes.iter().any(|note| Path::new(&note.path) == Path::new(dir)), "{dir}");
        }
        std::fs::write(root.path().join("sys/etc/conf.a/a.conf"), b"/alpha\n").unwrap();
        assert_eq!(super::ld_so_conf(&context, "/sys").unwrap(), [Path::new("/sys/alpha"), Path::new("/sys/beta")]);
        assert_eq!(
            super::configuration_files(&context, "/sys").unwrap(),
            [
                Path::new("/sys/etc/ld.so.conf"),
                Path::new("/sys/etc/conf.a/a.conf"),
                Path::new("/sys/etc/conf.b/b.conf")
            ]
        );
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn native_config_include_and_origin_bytes_are_not_replacement_aliases() {
        use bald_input_cache_state::CacheHandles;
        use bald_input_load::InputContext;
        use bald_input_storage::LinkStorage;
        use bald_script_text::native_path;
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        std::fs::write(etc.join("ld.so.conf"), b"/raw\xff\ninclude a\xff.conf\ninclude .\\/literal\\[x\\].conf\n")
            .unwrap();
        std::fs::write(etc.join(native_path(b"a\xff.conf").unwrap()), b"/raw\xc3\n").unwrap();
        std::fs::write(etc.join("a\u{fffd}.conf"), b"/decoy\n").unwrap();
        std::fs::write(etc.join("literal[x].conf"), b"/literal\n").unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, CacheHandles::new(None).recorder(), false, false, None);
        let prefix = root.path().to_str().unwrap();
        let dirs = super::ld_so_conf(&context, prefix).unwrap();
        assert_eq!(
            dirs,
            [
                root.path().join(native_path(b"raw\xff").unwrap()),
                root.path().join(native_path(b"raw\xc3").unwrap()),
                root.path().join("literal")
            ]
        );
        let origin = root.path().join(native_path(b"raw\xff").unwrap());
        assert_eq!(
            super::expand_native("$ORIGIN/$LIB/libx.so".into(), || origin.clone(), "lib64").unwrap(),
            origin.join("lib64/libx.so")
        );
    }
    #[test]
    fn include_limits_are_diagnostic_and_shallow_chains_exceed_old_limit() {
        use bald_input_cache_state::CacheHandles;
        use bald_input_load::InputContext;
        use bald_input_storage::LinkStorage;
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/ld.so.conf"), b"include 0.conf\n").unwrap();
        for n in 0..24 {
            std::fs::write(root.path().join(format!("etc/{n}.conf")), format!("include {}.conf\n", n + 1)).unwrap();
        }
        std::fs::write(root.path().join("etc/24.conf"), b"/last\n").unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, CacheHandles::new(None).recorder(), false, false, None);
        assert_eq!(super::ld_so_conf(&context, root.path().to_str().unwrap()).unwrap(), [root.path().join("last")]);
        std::fs::write(root.path().join("etc/24.conf"), b"include 0.conf\n").unwrap();
        assert!(
            super::ld_so_conf(&context, root.path().to_str().unwrap()).unwrap_err().to_string().contains("128 levels")
        );
        assert!(super::spend(&mut 0).unwrap_err().to_string().contains("65536 paths"));
    }
}
