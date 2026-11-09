#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 34, LTORUN (round 11, strict criteria): random multi-file C and
//! C++ programs with a random subset of files compiled with `-flto` (clang
//! full and thin, GCC with its plugin, clang-LTO mixed with GCC-native and
//! the reverse), archives with IR members, weak/strong/common symbols,
//! aliases, weakrefs, IFUNCs, TLS, constructors with priorities, module and
//! inline asm references, COMDAT inline functions, vtables, RTTI and
//! exceptions, `--wrap`, `--defsym`, `--gc-sections`, `--icf`, `-shared`
//! libraries with version scripts, `-r` with bitcode, ThinLTO caches and
//! bald's relink cache across edits, linked by bald in both personalities
//! and by GNU ld 2.44 (LLVMgold 18 / liblto_plugin) and LLD 23 (LLD 18 as
//! the same-LLVM cross-check) and run. Each test here is a minimized
//! divergence that runs the program.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A scratch directory holding `ld` -> bald, for `gcc -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn gcc(&self, args: &[&str]) -> std::process::Output {
        Command::new("gcc")
            .arg(format!("-B{}/", self.dir.display()))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }
}

/// Severity: crash (linker panic, category B).
///
/// Reference: GNU ld 2.44 and LLD 23 link a non-PIE executable with an
/// undefined weak reference under `-s`/`--strip-all` (an everyday
/// `gcc -no-pie -s` release link, here with `-flto` as well) and the
/// program prints `-1` (the weak reference is null).
///
/// Repro: `extern int maybe(void) __attribute__((weak));` tested and called
/// from `main`, `gcc -O2 -fno-pie [-flto] -c a.c && gcc -no-pie -s a.o`.
/// bald (GNU personality) panics with "index out of bounds: the len is 0"
/// at crates/bald-layout-assign-records/src/lib.rs `apply_locality`: under
/// `--strip-all` there are no `.symtab` global records, but the non-PIE
/// pass that omits unreferenced undefined weak symbols indexes
/// `records[id.index()]` directly instead of going through `get_mut`.
#[test]
fn gnu_strip_all_non_pie_with_an_undefined_weak_reference_links_and_runs() {
    if !have("gcc") {
        eprintln!("skipping: gcc not found");
        return;
    }
    let case = Case::new();
    std::fs::write(
        case.dir.join("a.c"),
        "#include <stdio.h>\n\
         extern int maybe(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d\\n\", maybe ? maybe() : -1); return 0; }\n",
    )
    .unwrap();
    for lto in [None, Some("-flto")] {
        let mut compile = vec!["-O2", "-fno-pie", "-c", "a.c", "-o", "a.o"];
        compile.extend(lto);
        let out = case.gcc(&compile);
        assert!(out.status.success(), "gcc -c: {}", String::from_utf8_lossy(&out.stderr));
        let mut link = vec!["-no-pie", "-s", "a.o", "-o", "prog"];
        link.extend(lto);
        let out = case.gcc(&link);
        assert!(
            out.status.success(),
            "bald failed the {lto:?} -no-pie -s link: {}",
            String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
        );
        let run = Command::new(case.dir.join("prog")).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&run.stdout), "-1\n", "{lto:?}");
    }
}
