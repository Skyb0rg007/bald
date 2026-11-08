#![cfg(target_os = "linux")]
//! Round-28 audit: linker-defined / reserved symbols (values, binding, visibility, export).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

fn have(tool: &str) -> bool {
    let ok = Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success());
    if !ok {
        eprintln!("skipping: {tool} missing");
    }
    ok
}

/// A scratch directory holding `bin/ld` (and `bin/<triple>-ld`) pointing at bald.
fn scratch(triple: &str) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld".to_string(), format!("{triple}-ld")] {
        std::os::unix::fs::symlink(bald_executable(), bin.join(name)).unwrap();
    }
    (tmp, bin)
}

fn dynamic_symbol_names(readelf: &str, file: &Path) -> Vec<String> {
    let out = Command::new(readelf).args(["--dyn-syms", "-W"]).arg(file).output().unwrap();
    assert!(out.status.success(), "readelf failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[0].ends_with(':')).then(|| fields[7].to_string())
        })
        .collect()
}

const RESERVED_REFERENCES: &str = r#"#include <stdio.h>
extern const char __ehdr_start[];
extern void (*__init_array_start[])(void), (*__init_array_end[])(void);
int main(void) {
  printf("%c%c%c %ld\n", __ehdr_start[1], __ehdr_start[2], __ehdr_start[3],
         (long)(__init_array_end - __init_array_start));
  return 0;
}
"#;

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld defines `__ehdr_start` as a forced-local symbol and the
/// `__preinit_array_*`/`__init_array_*`/`__fini_array_*` markers with
/// `PROVIDE_HIDDEN` in its default script (`_DYNAMIC` is local too), so none
/// of them ever reaches `.dynsym`. On riscv64 and s390x, whose GNU backends
/// export the definitions behind ordinary GOT references in an executable,
/// GNU ld 2.44 (riscv64) / 2.42 (s390x) still leaves them out: a program that
/// reads its own ELF header through `__ehdr_start` and walks
/// `__init_array_start..__init_array_end` has none of these names in
/// `.dynsym`. bald's GOT-reference export scan (`bald-layout-gnu-got-exports`)
/// skips only symbols whose visibility is hidden/internal, and bald gives
/// these GNU linker-defined symbols default visibility, so the PIE exports
/// `__ehdr_start` (as a GLOBAL SHN_ABS symbol), `__init_array_start` and
/// `__init_array_end` (and, without `-pie`, `__rela_iplt_start/end`): the
/// executable's dynamic symbol table publishes image-internal markers that
/// other modules can bind to and that ABI/symbol-table checkers report.
#[test]
fn gnu_got_referenced_linker_markers_stay_out_of_the_riscv_and_s390x_dynamic_symbol_table() {
    let mut ran = false;
    for triple in ["riscv64-linux-gnu", "s390x-linux-gnu"] {
        let gcc = format!("{triple}-gcc");
        let readelf = "readelf";
        if !have(&gcc) || !have(readelf) {
            continue;
        }
        let (tmp, bin) = scratch(triple);
        let source = tmp.path().join("main.c");
        std::fs::write(&source, RESERVED_REFERENCES).unwrap();
        let exe = tmp.path().join("main");
        let out = Command::new(&gcc)
            .arg(format!("-B{}/", bin.display()))
            .args(["-O1", "-pie", "-fPIE"])
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{triple} link failed:\n{}", String::from_utf8_lossy(&out.stderr));
        let names = dynamic_symbol_names(readelf, &exe);
        let leaked: Vec<&String> = names
            .iter()
            .filter(|name| {
                matches!(name.as_str(), "__ehdr_start" | "__init_array_start" | "__init_array_end" | "_DYNAMIC")
            })
            .collect();
        assert!(leaked.is_empty(), "{triple}: GNU keeps these linker-defined markers out of .dynsym: {leaked:?}");
        ran = true;
    }
    if !ran {
        eprintln!("skipping: no riscv64/s390x cross toolchain");
    }
}
