#![cfg(target_os = "linux")]
//! Round-30 audit of the LTO common-symbol repairs (largest IR common
//! before code generation, IR commons as dynamic-list data, LLD Fortran
//! common upgrades) against GNU ld 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn have_clang_thin_lto(dir: &Path) -> bool {
    let probe = dir.join("probe.c");
    std::fs::write(&probe, "int main(void){return 0;}\n").unwrap();
    let out = Command::new("clang").args(["-flto=thin", "-c"]).arg(&probe).arg("-o").arg(dir.join("probe.o")).output();
    if !out.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang -flto=thin unavailable");
        return false;
    }
    true
}

/// Severity: runtime. Input: compiler-generated (`-fcommon` C built with
/// `clang -flto=thin`: `int table[2];` in the first unit and
/// `int table[64];` in the second, which writes all 64 elements; linked
/// with `clang -fuse-ld=lld`).
///
/// LLD 23 resolves bitcode commons like native ones: the larger COMMON
/// prevails (`CommonSymbol` keeps the bigger size), so the second module
/// is prevailing for `table`, ThinLTO emits it as the 256-byte COMMON and
/// the program prints `guard=0 table=1`. bald's ld.lld personality keeps
/// the first (smaller) IR common as prevailing: the second module's copy
/// becomes a declaration, `table` is 8 bytes (`nm -S`), and the loop in
/// the second unit overwrites the next `.bss` object (`guard=16`). Same
/// with a full-LTO first unit and a ThinLTO second one, with three units,
/// `-pie`/`-no-pie`/`-rdynamic` (the exported `.dynsym` entry is 8 bytes
/// too) and on AArch64. Full LTO alone is unaffected (LLVM merges regular
/// LTO commons itself). The 537720ce4 repair ("largest IR common") covers
/// the GNU/GCC path only; under GNU ld the LLVMgold plugin passes no
/// common size, so GNU ld 2.44 itself keeps 8 bytes there (not counted).
/// `ld.lld -r` of such bitcode also keeps the first copy's COMMON size.
/// Likely: crates/bald-lto-resolution/src/lib.rs (`settle` compares
/// `PluginSym::size`, which the LLVM plugin claim leaves 0 for bitcode
/// commons, so the first IR common wins) together with the ld.lld LTO
/// claim path (crates/bald-link-lto-plugin), which needs the irsymtab
/// common size.
#[test]
fn lld_thin_lto_larger_ir_common_prevails_over_an_earlier_smaller_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    if !have_clang_thin_lto(dir) {
        return;
    }
    std::fs::write(
        dir.join("d1.c"),
        r#"#include <stdio.h>
int table[2];
int guard[16];
void fill(int n);
int main(int argc, char **argv) {
  (void)argv;
  fill(argc * 64);
  int s = 0;
  for (int i = 0; i < 16; i++) s += ((volatile int *)guard)[i];
  printf("guard=%d table=%d\n", s, ((volatile int *)table)[1]);
  return 0;
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("d2.c"),
        "int table[64];\nvoid fill(int n){ for(int i=0;i<n;i++) ((volatile int*)table)[i]=1; }\n",
    )
    .unwrap();
    for name in ["d1", "d2"] {
        ok(
            Command::new("clang")
                .args(["-O2", "-fcommon", "-flto=thin", "-c"])
                .arg(format!("{name}.c"))
                .arg("-o")
                .arg(format!("{name}.o"))
                .current_dir(dir),
            "clang",
        );
    }
    let bald_dir = dir.join("bald-bin");
    std::fs::create_dir_all(&bald_dir).unwrap();
    let bald = bald_dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).unwrap();
    let mut results = Vec::new();
    for (linker, tag) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald, "bald")] {
        ok(
            Command::new("clang")
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args(["-O2", "-flto=thin", "d1.o", "d2.o", "-o", tag])
                .current_dir(dir)
                .env("BALD_CACHE", "0"),
            &format!("{tag} link"),
        );
        let out = ok(&mut Command::new(dir.join(tag)), &format!("{tag} run"));
        results.push(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    assert_eq!(results[0], "guard=0 table=1\n", "LLD 23 reference changed");
    assert_eq!(
        results[1], results[0],
        "the larger ThinLTO common must prevail so the second unit's writes stay inside `table`"
    );
}
