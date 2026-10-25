//! The directory lists GNU ld searches for a DT_NEEDED entry, spelled as
//! ldelf.c builds them: colon-separated strings, `$ORIGIN` and `$LIB`
//! expanded in each candidate, and the sysroot put in front of absolute
//! directories where GNU ld puts it there.

use bald_elf_types::Arch;
use bald_input_load::{InputContext, mmap_input};
use std::path::{Path, PathBuf};

/// `ldelf_add_sysroot`: the sysroot in front of each absolute entry.
pub fn add_sysroot(path: &str, sysroot: &str) -> String {
    if sysroot.is_empty() {
        return path.to_string();
    }
    let entries = path.split(':').map(|entry| {
        if entry.starts_with('/') {
            format!("{sysroot}{entry}")
        } else {
            entry.to_string()
        }
    });
    entries.collect::<Vec<_>>().join(":")
}

/// The default script's `SEARCH_DIR`s of a Debian-style GNU ld for `arch`,
/// with `=` replaced by the sysroot: the multiarch directories, the
/// `lib<suffix>` ones, the plain ones, then the tool directory.
pub fn default_dirs(arch: Arch, sysroot: &str) -> Vec<String> {
    let (triple, suffixes): (&str, &[&str]) = match arch {
        Arch::X86_64 => ("x86_64-linux-gnu", &["64"]),
        Arch::X86 => ("i386-linux-gnu", &["32"]),
        Arch::Aarch64 => ("aarch64-linux-gnu", &[]),
        Arch::Aarch64Be => ("aarch64_be-linux-gnu", &[]),
        Arch::Arm => ("arm-linux-gnueabihf", &[]),
        Arch::ArmBe => ("armeb-linux-gnueabihf", &[]),
        Arch::Riscv64 => ("riscv64-linux-gnu", &["64/lp64d", "64"]),
        Arch::Riscv64Be => ("riscv64be-linux-gnu", &["64/lp64d", "64"]),
        Arch::Riscv32 => ("riscv32-linux-gnu", &["32/ilp32d", "32"]),
        Arch::Riscv32Be => ("riscv32be-linux-gnu", &["32/ilp32d", "32"]),
        Arch::LoongArch64 => ("loongarch64-linux-gnu", &["64"]),
        Arch::LoongArch32 => ("loongarch32-linux-gnu", &[]),
        Arch::Ppc64 => ("powerpc64le-linux-gnu", &["64"]),
        Arch::Ppc64V1 | Arch::Ppc64Be => ("powerpc64-linux-gnu", &["64"]),
        Arch::Ppc32 => ("powerpc-linux-gnu", &["32"]),
        Arch::S390x => ("s390x-linux-gnu", &["64"]),
        Arch::Sparc64 => ("sparc64-linux-gnu", &["64"]),
        Arch::M68k => ("m68k-linux-gnu", &[]),
        Arch::Sh4 => ("sh4-linux-gnu", &[]),
        Arch::Sh4Be => ("sh4eb-linux-gnu", &[]),
    };
    let mut dirs: Vec<String> = ["/usr/local/lib/", "/lib/", "/usr/lib/"]
        .iter()
        .map(|prefix| format!("{prefix}{triple}"))
        .collect();
    for prefix in ["/usr/local/lib", "/lib", "/usr/lib"] {
        dirs.extend(suffixes.iter().map(|suffix| format!("{prefix}{suffix}")));
    }
    dirs.extend(["/usr/local/lib", "/lib", "/usr/lib"].map(String::from));
    dirs.extend((suffixes.iter()).map(|suffix| format!("/usr/{triple}/lib{suffix}")));
    dirs.push(format!("/usr/{triple}/lib"));
    dirs.into_iter()
        .map(|dir| format!("{sysroot}{dir}"))
        .collect()
}

/// Whether GNU ld for `arch` would be a native linker on this host, which
/// is what lets it search `LD_RUN_PATH` and `LD_LIBRARY_PATH`.
pub fn native(arch: Arch) -> bool {
    cfg!(target_os = "linux")
        && match arch {
            Arch::X86_64 | Arch::X86 => cfg!(target_arch = "x86_64") || cfg!(target_arch = "x86"),
            Arch::Aarch64 => cfg!(all(target_arch = "aarch64", target_endian = "little")),
            Arch::Riscv64 => cfg!(target_arch = "riscv64"),
            Arch::Arm => cfg!(target_arch = "arm"),
            Arch::LoongArch64 => cfg!(target_arch = "loongarch64"),
            Arch::Ppc64 => cfg!(all(target_arch = "powerpc64", target_endian = "little")),
            Arch::Ppc64Be => cfg!(all(
                target_arch = "powerpc64",
                target_endian = "big",
                target_env = "musl"
            )),
            Arch::S390x => cfg!(target_arch = "s390x"),
            _ => false,
        }
}

/// Read GNU's indirect-dependency configuration in encounter order. Native
/// paths stay native through sysroot prefixing and the dependency search.
pub fn ld_so_conf(context: &InputContext<'_>, sysroot: &str) -> anyhow::Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let mut budget = 65536usize;
    if !parse_conf(
        context,
        Path::new(&format!("{sysroot}/usr/etc/ld.so.conf")),
        &mut dirs,
        0,
        &mut budget,
    )? {
        parse_conf(
            context,
            Path::new(&format!("{sysroot}/etc/ld.so.conf")),
            &mut dirs,
            0,
            &mut budget,
        )?;
    }
    Ok(dirs
        .into_iter()
        .map(|dir| {
            if !sysroot.is_empty() && dir.is_absolute() {
                Path::new(sysroot).join(dir.strip_prefix("/").unwrap_or(&dir))
            } else {
                dir
            }
        })
        .collect())
}

fn spend(budget: &mut usize) -> anyhow::Result<()> {
    *budget = budget
        .checked_sub(1)
        .ok_or_else(|| anyhow::anyhow!("ld.so.conf include expansion exceeds 65536 paths"))?;
    Ok(())
}

fn parse_conf(
    context: &InputContext<'_>,
    filename: &Path,
    dirs: &mut Vec<PathBuf>,
    depth: usize,
    budget: &mut usize,
) -> anyhow::Result<bool> {
    if depth > 128 {
        anyhow::bail!(
            "ld.so.conf includes exceed 128 levels at {}",
            filename.display()
        );
    }
    spend(budget)?;
    note_native(context, filename);
    let Ok(data) = mmap_input(context, filename) else {
        bald_input_cache_state::note_miss(context.cache_recorder(), filename);
        return Ok(false);
    };
    for line in data.split(|&b| b == b'\n') {
        let line = line.split(|&b| b == b'#').next().unwrap_or_default();
        let line = line.trim_ascii_start();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(b"include")
            && rest.first().is_some_and(u8::is_ascii_whitespace)
        {
            for pattern in rest
                .split(u8::is_ascii_whitespace)
                .filter(|word| !word.is_empty())
            {
                include(context, filename, pattern, dirs, depth + 1, budget)?;
            }
            continue;
        }
        let end = line
            .iter()
            .position(|b| *b == b'=' || b.is_ascii_whitespace())
            .unwrap_or(line.len());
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
) -> anyhow::Result<()> {
    let native = bald_script_text::native_path(pattern).map_err(anyhow::Error::msg)?;
    let pattern = if native.is_absolute() {
        native
    } else {
        filename.parent().unwrap_or(Path::new("")).join(native)
    };
    if !pattern
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
    {
        parse_conf(context, &pattern, dirs, depth, budget)?;
        return Ok(());
    }
    for file in expand(context, &pattern, budget)? {
        parse_conf(context, &file, dirs, depth, budget)?;
    }
    Ok(())
}

fn expand(
    context: &InputContext<'_>,
    pattern: &Path,
    budget: &mut usize,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut paths = vec![if pattern.is_absolute() {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    }];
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
                let dir = if base.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    &base
                };
                note_native(context, dir);
                let Ok(entries) = std::fs::read_dir(context.resolve(dir)) else {
                    bald_input_cache_state::note_miss(context.cache_recorder(), dir);
                    continue;
                };
                note_listing(context, dir);
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if matches(part, name.as_encoded_bytes())? {
                        spend(budget)?;
                        next.push(base.join(name));
                    }
                }
            } else {
                next.push(
                    base.join(bald_script_text::native_path(part).map_err(anyhow::Error::msg)?),
                );
            }
        }
        paths = next;
    }
    paths.sort();
    Ok(paths)
}

/// Existing star/question patterns keep their allocation-free byte matcher.
/// POSIX adds libc's complete bracket/collation grammar for complex patterns.
fn matches(pattern: &[u8], name: &[u8]) -> anyhow::Result<bool> {
    if name.starts_with(b".") && !(pattern.starts_with(b".") || pattern.starts_with(b"\\.")) {
        return Ok(false);
    }
    #[cfg(unix)]
    if pattern.iter().any(|b| matches!(b, b'[' | b'\\'))
        || (!name.is_ascii() && pattern.contains(&b'?'))
    {
        let pattern = std::ffi::CString::new(pattern)?;
        let name = std::ffi::CString::new(name)?;
        // SAFETY: locale objects are thread-local while installed. Both
        // strings are live; no panicking Rust code runs before restoration.
        return unsafe {
            let mask = libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK;
            let mut locale = libc::newlocale(mask, c"".as_ptr(), std::ptr::null_mut());
            if locale.is_null() {
                locale = libc::newlocale(mask, c"C".as_ptr(), std::ptr::null_mut());
            }
            if locale.is_null() {
                anyhow::bail!("cannot initialize ld.so.conf glob locale");
            }
            let previous = libc::uselocale(locale);
            let result = libc::fnmatch(pattern.as_ptr(), name.as_ptr(), libc::FNM_PERIOD);
            libc::uselocale(previous);
            libc::freelocale(locale);
            Ok(result == 0)
        };
    }
    Ok(bald_symbol_pattern::matches_wildcard_bytes(pattern, name))
}

/// String-only cache proofs cannot certify native byte paths. The existing
/// input-reader sentinel forces a fresh link instead of proving a lossy alias.
pub(super) fn note_native(context: &InputContext<'_>, path: &Path) {
    if path.to_str().is_none() && context.cache_recorder().is_enabled() {
        bald_input_cache_state::note_input(
            context.cache_recorder(),
            "\0non-UTF8 ld.so.conf path",
            &[],
            bald_input_name::NoteTime {
                mtime_ns: 0,
                stamp: 0,
            },
            false,
            None,
        );
    }
}

/// Every enumerated directory participates in the cache proof, including
/// intermediate components with no current matching child.
fn note_listing(context: &InputContext<'_>, dir: &Path) {
    let cache = context.cache_recorder();
    if !cache.is_enabled() {
        return;
    }
    let Ok(metadata) = std::fs::metadata(context.resolve(dir)) else {
        return;
    };
    let Ok(len) = usize::try_from(metadata.len()) else {
        return;
    };
    let data: &[u8] = context.storage().with_arena(|arena| {
        let data = arena.alloc(len);
        data.fill(0);
        data
    });
    bald_input_cache_state::note_input(
        cache,
        dir.to_str().unwrap_or("\0non-UTF8 ld.so.conf directory"),
        data,
        bald_input_name::note_time(&metadata),
        bald_input_name::changed_recently(&metadata),
        None,
    );
}

/// Replace loader tokens only when present; ordinary candidate paths retain
/// their existing allocation. Raw origin directories never pass through UTF-8.
pub fn expand_native(
    mut filename: PathBuf,
    origin: impl Fn() -> PathBuf,
    lib: &str,
) -> anyhow::Result<PathBuf> {
    let mut offset = 0;
    while let Some(at) = filename.as_os_str().as_encoded_bytes()[offset..]
        .iter()
        .position(|&b| b == b'$')
    {
        let bytes = filename.as_os_str().as_encoded_bytes();
        let var = offset + at;
        let end = bytes[var..]
            .iter()
            .position(|&b| b == b'/')
            .map_or(bytes.len(), |at| var + at);
        let token = bytes[var + 1..end]
            .strip_prefix(b"{")
            .unwrap_or(&bytes[var + 1..end]);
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
    use super::{add_sysroot, expand_native, matches};

    #[test]
    fn tokens_expand_as_ldelf_does() {
        for (input, expected) in [
            ("$ORIGIN/libx.so", "/o/libx.so"),
            ("${ORIGIN}/../libx.so", "/o/../libx.so"),
            ("/a/$LIB/libx.so", "/a/lib64/libx.so"),
            ("/a/$PLATFORM/libx.so", "/a/$PLATFORM/libx.so"),
            ("$ORIGIN", "/o"),
        ] {
            assert_eq!(
                expand_native(input.into(), || "/o".into(), "lib64").unwrap(),
                std::path::Path::new(expected)
            );
        }
    }

    #[test]
    fn sysroot_prefixes_absolute_entries() {
        assert_eq!(add_sysroot("/a:b:/c", "/s"), "/s/a:b:/s/c");
        assert_eq!(add_sysroot("/a", ""), "/a");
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
        std::fs::write(
            root.path().join("sys/etc/ld.so.conf"),
            b"include conf.*/[a-z].conf\n",
        )
        .unwrap();
        std::fs::write(root.path().join("sys/etc/conf.b/b.conf"), b"/beta\n").unwrap();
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
        let context = InputContext::new(&storage, handles.recorder(), false, false, None)
            .with_chroot(Some(root.path()));
        assert_eq!(
            super::ld_so_conf(&context, "/sys").unwrap(),
            [Path::new("/sys/beta")]
        );
        let notes = handles.recorder().read().recorded_inputs();
        for dir in ["/sys/etc", "/sys/etc/conf.a", "/sys/etc/conf.b"] {
            assert!(notes.iter().any(|note| note.path == dir), "{dir}");
        }
        std::fs::write(root.path().join("sys/etc/conf.a/a.conf"), b"/alpha\n").unwrap();
        assert_eq!(
            super::ld_so_conf(&context, "/sys").unwrap(),
            [Path::new("/sys/alpha"), Path::new("/sys/beta")]
        );
    }

    #[test]
    #[cfg(unix)]
    fn native_config_include_and_origin_bytes_are_not_replacement_aliases() {
        use bald_input_cache_state::CacheHandles;
        use bald_input_load::InputContext;
        use bald_input_storage::LinkStorage;
        use bald_script_text::native_path;
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        std::fs::write(
            etc.join("ld.so.conf"),
            b"/raw\xff\ninclude a\xff.conf\ninclude .\\/literal\\[x\\].conf\n",
        )
        .unwrap();
        std::fs::write(etc.join(native_path(b"a\xff.conf").unwrap()), b"/raw\xc3\n").unwrap();
        std::fs::write(etc.join("a\u{fffd}.conf"), b"/decoy\n").unwrap();
        std::fs::write(etc.join("literal[x].conf"), b"/literal\n").unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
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
            super::expand_native("$ORIGIN/$LIB/libx.so".into(), || origin.clone(), "lib64")
                .unwrap(),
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
            std::fs::write(
                root.path().join(format!("etc/{n}.conf")),
                format!("include {}.conf\n", n + 1),
            )
            .unwrap();
        }
        std::fs::write(root.path().join("etc/24.conf"), b"/last\n").unwrap();
        let storage = LinkStorage::new();
        let context = InputContext::new(
            &storage,
            CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        assert_eq!(
            super::ld_so_conf(&context, root.path().to_str().unwrap()).unwrap(),
            [root.path().join("last")]
        );
        std::fs::write(root.path().join("etc/24.conf"), b"include 0.conf\n").unwrap();
        assert!(
            super::ld_so_conf(&context, root.path().to_str().unwrap())
                .unwrap_err()
                .to_string()
                .contains("128 levels")
        );
        assert!(
            super::spend(&mut 0)
                .unwrap_err()
                .to_string()
                .contains("65536 paths")
        );
    }
}
