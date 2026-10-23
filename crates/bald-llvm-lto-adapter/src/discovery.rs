//! Shared PATH search; drivers supply filesystem/cache probes and precedence.
use bald_llvm_locate::compatibility::Selection;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

pub struct Library {
    pub path: PathBuf,
    /// Launcher whose real location supplied the library, for dependency tracking.
    pub clang: Option<PathBuf>,
    /// The library's LLVM release, when known.
    pub major: Option<u32>,
}

/// The newest LLVM releases that wrote a link's bitcode: of the inputs
/// themselves, and also counting every bitcode member of their archives.
/// libLTO must read the former, and the latter too if the link extracts
/// every member. One block at the start of each file says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Producers {
    pub inputs: Option<u32>,
    pub archives: Option<u32>,
}

impl Producers {
    pub fn add(&mut self, data: &[u8]) {
        self.inputs = self.inputs.max(bald_llvm_irsymtab::producer_major(data));
        self.archives = self
            .archives
            .max(bald_llvm_irsymtab::archive_producer_major(data));
    }

    pub fn of<'a>(inputs: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut producers = Self::default();
        for data in inputs {
            producers.add(data);
        }
        producers
    }

    fn newest(self) -> Option<u32> {
        self.inputs.max(self.archives)
    }
}

/// Why libLTO of `runtime` (`LLVM version 18.1.3`) cannot read `bitcode`,
/// when a newer LLVM wrote it: for the error of a link whose libLTO was
/// named, or chosen without an archive member that needs a newer one.
pub fn too_new(runtime: &str, bitcode: &[u8]) -> Option<String> {
    let reader = crate::adapter::llvm_major(runtime)?;
    let producer = bald_llvm_irsymtab::producer_major(bitcode)?;
    (producer > reader).then(|| {
        format!(
            "LLVM {producer} wrote this bitcode, which libLTO from LLVM {reader} cannot read; \
             pass --lto-library with libLTO from LLVM {producer} or newer"
        )
    })
}

/// Prefer the SDK selected during the source build, then search PATH. Explicit
/// CLI libraries and packaged backends are handled before calling this.
///
/// LLVM reads bitcode only from its own release or an older one: when the
/// bitcode's `producer` is newer than either library, take libLTO from the
/// nearest installed LLVM at least as new instead, and failing that, say
/// what to install.
///
/// An archive member counts unless only it needs a release that is not
/// installed: the link may never extract it, and if it does, reading it
/// fails with the same advice.
pub fn find_default(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    mut resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
    producers: Producers,
) -> anyhow::Result<Option<Library>> {
    let newest = producers.newest();
    let found = find_for(
        paths,
        direct_names,
        &mut is_file,
        &mut resolve_clang,
        newest,
    );
    if found.is_err() && producers.inputs < newest {
        if let Ok(Some(library)) = find_for(
            paths,
            direct_names,
            &mut is_file,
            &mut resolve_clang,
            producers.inputs,
        ) {
            return Ok(Some(library));
        }
    }
    found
}

fn find_for(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
    producer: Option<u32>,
) -> anyhow::Result<Option<Library>> {
    let mut selection = Selection::new(producer);
    // Probe even a missing SDK through the driver's recorder so installing or
    // removing it cannot leave an incremental link using stale discovery.
    let path = bald_lto_built::builtin::library_path();
    if is_file(&path) {
        let major = bald_lto_built::builtin::library_major();
        if selection.accepts(&path, major) {
            return Ok(Some(Library {
                path,
                clang: None,
                major,
            }));
        }
    }
    if let Some(found) = find(paths, direct_names, &mut is_file, resolve_clang) {
        let major = bald_llvm_locate::major_of_file(&found.path);
        if selection.accepts(&found.path, major) {
            return Ok(Some(Library { major, ..found }));
        }
    }
    let Some(producer) = producer else {
        return Ok(None);
    };
    let names = [
        "lib/libLTO.so",
        "lib/libLTO.dylib",
        "bin/LTO.dll",
        "bin/libLTO.dll",
    ];
    if let Some(newer) = selection.fallback(&names) {
        if is_file(&newer.path) {
            return Ok(Some(Library {
                path: newer.path,
                clang: None,
                major: Some(newer.major),
            }));
        }
    }
    let found = selection.found_description();
    anyhow::bail!(
        "LLVM {producer} wrote this bitcode, which needs libLTO from LLVM {producer} or newer, \
         but {found}; install LLVM {producer} (on Debian and Ubuntu, llvm-{producer} from \
         apt.llvm.org, which puts it in /usr/lib/llvm-{producer}), put its clang-{producer} \
         on PATH, or pass --lto-library=PATH"
    )
}

/// Search each PATH entry before moving to the next. Direct library names are
/// format policy; resolved clang locations use the established common order.
pub fn find(
    paths: &OsStr,
    direct_names: &[&str],
    mut is_file: impl FnMut(&Path) -> bool,
    mut resolve_clang: impl FnMut(&Path) -> Option<PathBuf>,
) -> Option<Library> {
    for dir in std::env::split_paths(paths) {
        for name in direct_names {
            let path = dir.join(name);
            if is_file(&path) {
                return Some(Library {
                    path,
                    clang: None,
                    major: None,
                });
            }
        }
        let clang = dir.join(if cfg!(windows) { "clang.exe" } else { "clang" });
        let Some(real) = resolve_clang(&clang) else {
            continue;
        };
        let Some(bin) = real.parent() else { continue };
        for name in [
            "LTO.dll",
            "libLTO.dll",
            "../lib/libLTO.so",
            "../lib/libLTO.dylib",
        ] {
            let path = bin.join(name);
            if is_file(&path) {
                return Some(Library {
                    path,
                    clang: Some(clang),
                    major: None,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_directory_precedence_and_launcher_dependency() {
        let paths = std::env::join_paths(["first", "second"]).unwrap();
        let expected = PathBuf::from("version/bin/../lib/libLTO.so");
        let found = find(
            &paths,
            &["direct"],
            |p| p == expected || p == Path::new("second/direct"),
            |p| {
                (p.parent() == Some(Path::new("first"))).then(|| PathBuf::from("version/bin/clang"))
            },
        )
        .unwrap();
        assert_eq!(found.path, expected);
        assert_eq!(found.clang.unwrap().parent(), Some(Path::new("first")));
        let found = find(
            &paths,
            &["direct"],
            |p| p == Path::new("first/direct"),
            |_| panic!("direct library must avoid probing clang"),
        )
        .unwrap();
        assert_eq!(found.path, Path::new("first/direct"));
        assert!(found.clang.is_none());
    }
    #[test]
    fn finds_msys2_liblto_through_the_compiler_on_path() {
        let paths = std::env::join_paths(["sdk/bin"]).unwrap();
        let expected = PathBuf::from("sdk/bin/libLTO.dll");
        let found = find(
            &paths,
            &[],
            |path| path == expected,
            |_| Some(PathBuf::from("sdk/bin/clang.exe")),
        )
        .unwrap();
        assert_eq!(found.path, expected);
        assert!(found.clang.is_some());
    }
    #[test]
    fn preserves_probe_order_and_missing_results() {
        let paths = std::env::join_paths(["bin"]).unwrap();
        let mut probes = Vec::new();
        assert!(find(
            &paths,
            &["one", "two"],
            |p| {
                probes.push(p.to_owned());
                false
            },
            |_| None
        )
        .is_none());
        assert_eq!(probes, [PathBuf::from("bin/one"), PathBuf::from("bin/two")]);
    }
}
