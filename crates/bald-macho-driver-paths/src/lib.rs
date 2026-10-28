use bald_input_cache_state as cache;
use bald_input_load::InputContext;
use bald_llvm_locate::compatibility::Selection;
use bald_macho_core::Arch;
use bald_macho_types as macho;
use std::path::{Path, PathBuf};

/// Where the toolchain's `libLTO.dylib` lives, when the driver did not say.
///
/// clang passes `-lto_library` on every link it drives, so this is only for a
/// linker invoked directly. Apple-produced bitcode requires Apple libLTO.
/// For upstream bitcode prefer Cargo's installed build SDK; otherwise
/// `xcrun -f clang` locates the active toolchain. LLVM reads bitcode only
/// from its own release or an older one, so when the bitcode's `producer`
/// is newer than either, the nearest installed LLVM at least as new supplies
/// libLTO (Homebrew's `llvm@<major>`, `clang-<major>` on `PATH`), and failing
/// that the link says what to install.
pub fn default_lto_library(producer: Option<u32>, apple: bool) -> anyhow::Result<Option<PathBuf>> {
    let mut selection = Selection::new(producer);
    if apple {
        if let Some(path) = xcode_lto_library()
            && selection.accepts(&path, bald_llvm_locate::major_of_file(&path))
        {
            return Ok(Some(path));
        }
        anyhow::bail!(
            "Apple bitcode requires a compatible Apple libLTO; select an Xcode toolchain or pass -lto_library"
        );
    }
    if let Some(path) = bald_lto_built::builtin::library() {
        let major = bald_lto_built::builtin::library_major();
        if selection.accepts(&path, major) {
            return Ok(Some(path));
        }
    }
    if let Some(path) = xcode_lto_library() {
        let major = bald_llvm_locate::major_of_file(&path);
        if selection.accepts(&path, major) {
            return Ok(Some(path));
        }
    }
    let Some(producer) = producer else {
        return Ok(None);
    };
    if let Some(newer) = selection.fallback(&["lib/libLTO.dylib", "lib/libLTO.so"]) {
        return Ok(Some(newer.path));
    }
    let found = selection.found_description();
    anyhow::bail!(
        "LLVM {producer} wrote this bitcode, which needs libLTO from LLVM {producer} or newer, \
         but {found}; install LLVM {producer} (with Homebrew, llvm@{producer}), put its \
         clang-{producer} on PATH, or pass -lto_library"
    )
}

fn xcode_lto_library() -> Option<PathBuf> {
    let out = std::process::Command::new("xcrun")
        .args(["-f", "clang"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let clang = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = Path::new(&clang)
        .parent()?
        .parent()?
        .join("lib/libLTO.dylib");
    p.exists().then_some(p)
}

/// How `-l` and `-framework` names are looked up.
pub struct Search<'a> {
    pub missing: Option<&'a std::sync::Mutex<Vec<PathBuf>>>,
    pub syslibroot: &'a [PathBuf],
    /// `-search_dylibs_first`: every directory is searched for a dylib
    /// before any is searched for an archive.
    pub dylibs_first: bool,
    /// `-Z`: only the `-L` and `-F` directories, not the system ones.
    pub no_defaults: bool,
    /// `--print-dylib-search`: report each path tried, as lld does.
    pub print: bool,
}

impl Search<'_> {
    /// `dirs` re-rooted under the SDK, then the system `defaults` unless -Z.
    pub fn dirs(&self, dirs: &[PathBuf], defaults: [&str; 2]) -> Vec<PathBuf> {
        let mut out = search_dirs(self.syslibroot, dirs);
        if !self.no_defaults {
            for dir in defaults {
                if self.syslibroot.is_empty() {
                    out.push(Path::new("/").join(dir));
                } else {
                    out.extend(self.syslibroot.iter().map(|root| root.join(dir)));
                }
            }
        }
        out
    }

    fn probe(&self, input_context: &InputContext<'_>, path: &Path) -> bool {
        let found = path.exists();
        if self.print {
            let verdict = if found { "found" } else { "not found" };
            println!("searched {}, {verdict}", path.display());
        }
        if !found {
            if let Some(missing) = self.missing {
                missing.lock().unwrap().push(path.to_owned());
            }
            cache::note_miss(input_context.cache_recorder(), path);
        }
        found
    }
}

/// Resolve `-l<name>`: in each directory, a dylib's stub before the dylib
/// (or a dylib named `.so`, which ld64 and ld64.lld also take), as both take
/// the `.tbd` first, then an archive, or with `-search_dylibs_first` every
/// directory's dylib first.
pub fn find_lib(
    input_context: &InputContext<'_>,
    name: &str,
    lib_dirs: &[PathBuf],
    search: &Search<'_>,
) -> Option<PathBuf> {
    let dirs = search.dirs(lib_dirs, ["usr/lib", "usr/local/lib"]);
    // ld64's -lcrt1.o names an object verbatim, without a lib prefix or
    // library suffix. It follows directory order in either search mode.
    if name.ends_with(".o") {
        return dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|path| search.probe(input_context, path));
    }
    let passes: &[&[&str]] = if search.dylibs_first {
        &[&["tbd", "dylib", "so"], &["a"]]
    } else {
        &[&["tbd", "dylib", "so", "a"]]
    };
    for extensions in passes {
        for dir in &dirs {
            for ext in *extensions {
                let p = dir.join(format!("lib{name}.{ext}"));
                if search.probe(input_context, &p) {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Resolve `-framework <name>` to a file, or None. `<name>,<suffix>`
/// prefers the binary `<name><suffix>` inside `<name>.framework`, as ld64
/// does, falling back to `<name>` in each directory.
pub fn find_framework(
    input_context: &InputContext<'_>,
    name: &str,
    fw_dirs: &[PathBuf],
    search: &Search<'_>,
) -> Option<PathBuf> {
    let (name, suffix) = name.split_once(',').unwrap_or((name, ""));
    let suffixed = format!("{name}{suffix}");
    let binaries: &[&str] = if suffix.is_empty() {
        &[name]
    } else {
        &[&suffixed, name]
    };
    for dir in search.dirs(fw_dirs, ["Library/Frameworks", "System/Library/Frameworks"]) {
        let base = dir.join(format!("{name}.framework"));
        for binary in binaries {
            for cand in [
                base.join(format!("{binary}.tbd")),
                base.join(binary),
                base.join("Versions/Current").join(format!("{binary}.tbd")),
                base.join("Versions/Current").join(binary),
            ] {
                if search.probe(input_context, &cand) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// Search directories for a `-L`/`-F` path, honouring `-syslibroot`.
///
/// ld64 re-roots search paths under the SDK, and it has to: a modern macOS
/// has no `/usr/lib/swift/libswiftCore.dylib` on disk at all — the runtime
/// lives in the dyld shared cache and only the SDK carries a `.tbd` stub. So
/// `swiftc`'s `-L/usr/lib/swift` means `<sdk>/usr/lib/swift`, and taking it
/// literally finds nothing and fails the link.
///
/// The re-rooted path is tried first and the literal one kept as a fallback,
/// which costs a stat on a miss and keeps a `-L` pointing at a real directory
/// outside the SDK working.
fn search_dirs(syslibroot: &[PathBuf], dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(dirs.len() * (syslibroot.len() + 1));
    for d in dirs {
        if let Ok(rel) = d.strip_prefix("/") {
            for root in syslibroot {
                if !d.starts_with(root) {
                    out.push(root.join(rel));
                }
            }
        }
        out.push(d.clone());
    }
    out
}

/// The cputype whose slice we want out of any universal input, and the
/// subtype to prefer over its baseline (arm64e, x86_64h), if any.
///
/// Only ever consulted for universal files: a thin input carries its own
/// cputype, and the link's target still comes from the objects.
pub fn macho_target_cputype(
    requested_arch: Option<&str>,
    paths: &[(PathBuf, bool, bool, bool)],
) -> (i32, Option<i32>) {
    const HOST: i32 = if cfg!(target_arch = "aarch64") {
        macho::CPU_TYPE_ARM64
    } else {
        macho::CPU_TYPE_X86_64
    };
    match requested_arch {
        Some("arm64") => return (macho::CPU_TYPE_ARM64, None),
        Some("arm64e") => return (macho::CPU_TYPE_ARM64, Some(macho::CPU_SUBTYPE_ARM64E)),
        Some("x86_64") => return (macho::CPU_TYPE_X86_64, None),
        Some("x86_64h") => return (macho::CPU_TYPE_X86_64, Some(X86_64_H)),
        // An -arch we do not model says nothing useful; keep looking.
        _ => {}
    }
    for (p, _, _, _) in paths {
        // 32 bytes: enough for a Mach-O header, and read only until the first
        // thin object answers — normally the very first input.
        let Ok(mut f) = std::fs::File::open(p) else {
            continue;
        };
        use std::io::Read;
        let mut hdr = [0u8; 32];
        if f.read_exact(&mut hdr).is_err() {
            continue;
        }
        // Fields read directly rather than through `filetype()`, whose
        // bytemuck cast panics on this 1-aligned stack buffer. cputype is at
        // 4, filetype at 12 (mach_header_64).
        let Some(file_type) = bald_binary_read::read_u32_le(&hdr, 12) else {
            continue;
        };
        let (Some(cputype), Some(subtype)) = (
            bald_binary_read::read_u32_le(&hdr, 4),
            bald_binary_read::read_u32_le(&hdr, 8),
        ) else {
            continue;
        };
        if bald_macho_read::is_macho(&hdr) && file_type == macho::MH_OBJECT {
            let ct = cputype as i32;
            // The capability bits are not part of the subtype's identity.
            let sub = subtype as i32 & 0x00ff_ffff;
            let preferred = matches!(
                (ct, sub),
                (macho::CPU_TYPE_ARM64, macho::CPU_SUBTYPE_ARM64E)
                    | (macho::CPU_TYPE_X86_64, X86_64_H)
            );
            if Arch::from_cputype(ct).is_some() {
                return (ct, preferred.then_some(sub));
            }
        }
    }
    (HOST, None)
}

/// `CPU_SUBTYPE_X86_64_H`, the Haswell subtype.
const X86_64_H: i32 = 8;
