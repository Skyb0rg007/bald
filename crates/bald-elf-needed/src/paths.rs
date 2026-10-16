//! The directory lists GNU ld searches for a DT_NEEDED entry, spelled as
//! ldelf.c builds them: colon-separated strings, `$ORIGIN` and `$LIB`
//! expanded in each candidate, and the sysroot put in front of absolute
//! directories where GNU ld puts it there.

use bald_elf_types::Arch;
use bald_input_load::{InputContext, mmap_input};
use std::path::Path;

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

/// The `$ORIGIN`, `${ORIGIN}`, `$LIB` and `${LIB}` tokens of a candidate
/// file name, as `ldelf_search_needed` replaces them: a token runs to the
/// next `/`, `$ORIGIN` is the directory of the library that needs the
/// entry, and any other token is left as written.
pub fn expand_tokens(filename: &str, origin: &dyn Fn() -> String, lib: &str) -> String {
    let mut name = filename.to_string();
    let mut offset = 0;
    while let Some(at) = name.get(offset..).and_then(|tail| tail.find('$')) {
        let var = offset + at;
        let end = name[var..].find('/').map(|slash| var + slash);
        let token = &name[var + 1..end.unwrap_or(name.len())];
        let token = token.strip_prefix('{').unwrap_or(token);
        let replacement = match token {
            "ORIGIN" | "ORIGIN}" => Some(origin()),
            "LIB" | "LIB}" => Some(lib.to_string()),
            _ => None,
        };
        let Some(replacement) = replacement else {
            offset = var + 1;
            continue;
        };
        name = match end {
            Some(end) => {
                offset = var + 1 + replacement.len();
                format!("{}{replacement}/{}", &name[..var], &name[end + 1..])
            }
            None => {
                offset = var + replacement.len();
                format!("{}{replacement}", &name[..var])
            }
        };
    }
    name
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

/// The directories `/etc/ld.so.conf` lists, read the way
/// `ldelf_check_ld_so_conf` reads it: under the sysroot, the copy beside
/// GNU ld's `/usr` prefix first, `include` lines expanded in place. Every
/// file read is an input of the link, for the relink cache.
pub fn ld_so_conf(input_context: &InputContext<'_>, sysroot: &str) -> Option<String> {
    let mut dirs = Vec::new();
    if !parse_conf(
        input_context,
        &format!("{sysroot}/usr/etc/ld.so.conf"),
        &mut dirs,
        0,
    ) {
        parse_conf(
            input_context,
            &format!("{sysroot}/etc/ld.so.conf"),
            &mut dirs,
            0,
        );
    }
    (!dirs.is_empty()).then(|| add_sysroot(&dirs.join(":"), sysroot))
}

fn parse_conf(
    input_context: &InputContext<'_>,
    filename: &str,
    dirs: &mut Vec<String>,
    depth: u32,
) -> bool {
    let Ok(data) = mmap_input(input_context, Path::new(filename)) else {
        bald_input_cache_state::note_miss(input_context.cache_recorder(), Path::new(filename));
        return false;
    };
    for line in String::from_utf8_lossy(data).lines() {
        let line = line.split('#').next().unwrap_or("");
        let line = line.trim_start_matches([' ', '\x0c', '\r', '\t', '\x0b']);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("include")
            && rest.starts_with([' ', '\t'])
        {
            for pattern in rest.split([' ', '\t']).filter(|word| !word.is_empty()) {
                if depth < 16 {
                    include(input_context, filename, pattern, dirs, depth + 1);
                }
            }
            continue;
        }
        let end = line
            .find(['=', ' ', '\t', '\x0c', '\r', '\x0b'])
            .unwrap_or(line.len());
        let dir = line[..end].trim_end_matches('/');
        dirs.push(dir.to_string());
    }
    true
}

/// An `include` pattern, relative to the including file's directory unless
/// absolute, globbed in its last component, in sorted order as glob(3)
/// returns it.
fn include(
    input_context: &InputContext<'_>,
    filename: &str,
    pattern: &str,
    dirs: &mut Vec<String>,
    depth: u32,
) {
    let pattern = if pattern.starts_with('/') {
        pattern.to_string()
    } else {
        let base = filename.rfind('/').map_or("", |slash| &filename[..=slash]);
        format!("{base}{pattern}")
    };
    let (dir, name) = pattern.rsplit_once('/').unwrap_or((".", &pattern));
    if !name.contains(['*', '?', '[']) {
        parse_conf(input_context, &pattern, dirs, depth);
        return;
    }
    let Ok(entries) = std::fs::read_dir(input_context.resolve(Path::new(dir))) else {
        bald_input_cache_state::note_miss(input_context.cache_recorder(), Path::new(dir));
        return;
    };
    note_listing(input_context, Path::new(dir));
    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|file| (!file.starts_with('.') || name.starts_with('.')) && matches(name, file))
        .collect();
    names.sort();
    for file in names {
        parse_conf(input_context, &format!("{dir}/{file}"), dirs, depth);
    }
}

/// Record a globbed directory as an input of the relink cache by its
/// identity: adding or removing a file there moves its time, which sends
/// the next link to a full one (the cache cannot read a directory, so any
/// change to it is a change to the link). The note's bytes only stand in
/// for its size.
fn note_listing(input_context: &InputContext<'_>, dir: &Path) {
    let cache = input_context.cache_recorder();
    if !cache.is_enabled() {
        return;
    }
    let Ok(metadata) = std::fs::metadata(input_context.resolve(dir)) else {
        return;
    };
    let Ok(len) = usize::try_from(metadata.len()) else {
        return;
    };
    let data: &[u8] = input_context.storage().with_arena(|arena| {
        let data = arena.alloc(len);
        data.fill(0);
        data
    });
    bald_input_cache_state::note_input(
        cache,
        &dir.to_string_lossy(),
        data,
        bald_input_name::note_time(&metadata),
        bald_input_name::changed_recently(&metadata),
        None,
    );
}

/// fnmatch(3) for `*` and `?`; a bracket is matched literally.
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n, mut star, mut resume) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            resume = n;
            p += 1;
        } else if let Some(at) = star {
            p = at + 1;
            resume += 1;
            n = resume;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::{add_sysroot, expand_tokens, matches};

    #[test]
    fn tokens_expand_as_ldelf_does() {
        let origin = || "/o".to_string();
        assert_eq!(
            expand_tokens("$ORIGIN/libx.so", &origin, "lib64"),
            "/o/libx.so"
        );
        assert_eq!(
            expand_tokens("${ORIGIN}/../libx.so", &origin, "lib64"),
            "/o/../libx.so"
        );
        assert_eq!(
            expand_tokens("/a/$LIB/libx.so", &origin, "lib"),
            "/a/lib/libx.so"
        );
        assert_eq!(
            expand_tokens("/a/$PLATFORM/libx.so", &origin, "lib"),
            "/a/$PLATFORM/libx.so"
        );
        assert_eq!(expand_tokens("$ORIGIN", &origin, "lib"), "/o");
    }

    #[test]
    fn sysroot_prefixes_absolute_entries() {
        assert_eq!(add_sysroot("/a:b:/c", "/s"), "/s/a:b:/s/c");
        assert_eq!(add_sysroot("/a", ""), "/a");
    }

    #[test]
    fn globs_match_like_fnmatch() {
        assert!(matches("*.conf", "libc.conf"));
        assert!(!matches("*.conf", "libc.conf~"));
        assert!(matches("a?c*", "abcdef"));
        assert!(!matches("a?c", "ac"));
    }
}
