#![cfg(target_os = "linux")]

//! The Mach-O edit harness shared by the library-use and structural patch
//! tests: a stand-in SDK, then a cached link, an edit and a relink beside a
//! fresh link and an optional ld64.lld reference.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";

/// A stand-in SDK: libSystem exporting `system_symbols`, and `libp.dylib` exporting `_p1` and the weak
/// definition `_pw`.
fn sdk(t: &Md, system_symbols: &str) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    for (file, install, symbols, weak) in [
        ("libSystem.tbd", "libSystem.B.dylib", system_symbols, ""),
        ("libp.tbd", "libp.dylib", "_p1", "\n    weak-symbols: [ _pw ]"),
    ] {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/{install}'\n\
                 exports:\n  - targets: {TARGETS}\n    symbols: [ {symbols} ]{weak}\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

pub(crate) struct Edit {
    pub(crate) cached: PathBuf,
    pub(crate) fresh: PathBuf,
    pub(crate) reference: Option<PathBuf>,
    pub(crate) stats: String,
}

/// How a test file's edits are set up and reported.
pub(crate) struct Sdk {
    /// The symbols the stand-in libSystem exports.
    pub(crate) system_symbols: &'static str,
    /// The `--stats` line markers [`Edit::stats`] keeps.
    pub(crate) stats: &'static [&'static str],
}

impl Sdk {
    /// Compile `fixed` and `first` for `arch`, link them `--incremental` with a
    /// private cache, then recompile `second` in place of `first` and relink with
    /// the same cache.
    pub(crate) fn edit(
        &self,
        arch: &str,
        version: &str,
        (fixed, fixed_flags): (&str, &[&str]),
        first: &str,
        second: &str,
        flags: &[&str],
    ) -> Option<(Md, Edit)> {
        if !have_tools() {
            eprintln!("skipping: clang/llvm tools for Mach-O are missing");
            return None;
        }
        let t = Md::new();
        let root = sdk(&t, self.system_symbols);
        let triple = format!("{arch}-apple-macos11");
        let target = ["clang", "-target", triple.as_str()];
        let fixed = t.compile(&target, "fixed.c", fixed, &[&["-O1"], fixed_flags].concat());
        let link = |linker: &Path, out: &Path, cache: Option<&Path>, edited: &Path| {
            let mut command = Command::new(linker);
            match cache {
                Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
                None => command.env("BALD_CACHE", "0"),
            };
            let output = command
                .args(["-arch", arch, "-platform_version", "macos", version, version, "-syslibroot"])
                .arg(&root)
                .args(["-lSystem", "-lp"])
                .args(flags)
                .arg("-o")
                .arg(out)
                .arg(edited)
                .arg(&fixed)
                .output()
                .unwrap();
            assert_success(&output, "link");
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        let bald = bald_executable();
        let cache = t.path("cache");
        std::fs::create_dir_all(t.path("cached")).unwrap();
        let cached = t.path("cached/out");
        let edited = t.compile(&target, "edited.c", first, &["-O1"]);
        link(&bald, &cached, Some(&cache), &edited);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let edited = t.compile(&target, "edited.c", second, &["-O1"]);
        let stats = link(&bald, &cached, Some(&cache), &edited);
        let fresh = t.path("fresh");
        link(&bald, &fresh, None, &edited);
        let reference = reference_lld_path(Flavor::Ld64Lld);
        let reference = reference.is_file().then(|| {
            let out = t.path("reference");
            link(&reference, &out, None, &edited);
            out
        });
        let stats = stats
            .lines()
            .filter(|line| self.stats.iter().any(|marker| line.contains(marker)))
            .collect::<Vec<_>>()
            .join("\n");
        Some((t, Edit { cached, fresh, reference, stats }))
    }
}
