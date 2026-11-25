#![cfg(target_os = "linux")]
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

/// LLD 23 resolves bitcode commons like native ones: the larger COMMON prevails
/// (`CommonSymbol` keeps the bigger size), so the second module is prevailing
/// for `table`, ThinLTO emits it as the 256-byte COMMON and the program prints
/// `guard=0 table=1`. Same with a full-LTO first unit and a ThinLTO second one,
/// with three units, `-pie`/`-no-pie`/`-rdynamic` (the exported `.dynsym` entry
/// is 8 bytes too) and on AArch64. Full LTO alone is unaffected (LLVM merges
/// regular LTO commons itself). `ld.lld -r` of such bitcode also keeps the
/// first copy's COMMON size.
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
    std::fs::write(dir.join("d3.c"), "int table[8];\n").unwrap();
    for (first, second, hidden, reverse) in [
        ("thin", "thin", false, false),
        ("thin", "thin", false, true),
        ("full", "thin", false, false),
        ("thin", "full", false, false),
        ("thin", "thin", true, false),
    ] {
        for (name, mode) in [("d1", first), ("d2", second), ("d3", "thin")] {
            ok(
                Command::new("clang")
                    .args([
                        "-O2",
                        "-fcommon",
                        &format!("-flto={mode}"),
                        "-c",
                        &format!("{name}.c"),
                        "-o",
                        &format!("{name}.o"),
                    ])
                    .current_dir(dir),
                "clang LTO variant",
            );
            if hidden {
                let path = dir.join(format!("{name}.o"));
                let bytes = std::fs::read(&path).unwrap();
                let bytes = bald_llvm_irsymtab::bitstream::without_symbol_tables(&bytes).unwrap().unwrap();
                std::fs::write(path, bytes).unwrap();
            }
        }
        for (linker, tag) in [(reference_lld_path(Flavor::LdLld), "ref"), (bald.clone(), "bald")] {
            let inputs = if reverse { ["d2.o", "d1.o", "d3.o"] } else { ["d1.o", "d2.o", "d3.o"] };
            ok(
                Command::new("clang")
                    .arg("-fuse-ld=lld")
                    .arg(format!("--ld-path={}", linker.display()))
                    .args(["-O2", "-flto=thin", "-rdynamic"])
                    .args(inputs)
                    .args(["-o", tag])
                    .current_dir(dir)
                    .env("BALD_CACHE", "0"),
                tag,
            );
            let out = ok(&mut Command::new(dir.join(tag)), tag);
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "guard=0 table=1\n",
                "{tag}: {first}/{second}, hidden={hidden}, reverse={reverse}"
            );
            let table = ok(Command::new("readelf").args(["--dyn-syms", "-W", tag]).current_dir(dir), "readelf");
            let text = String::from_utf8_lossy(&table.stdout);
            let row = text.lines().find(|line| line.split_whitespace().last() == Some("table")).unwrap();
            assert_eq!(row.split_whitespace().nth(2), Some("256"), "{tag}: {row}");
        }
    }
}
