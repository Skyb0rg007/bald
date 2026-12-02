#![cfg(target_os = "linux")]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_tools::available;
use std::path::{Path, PathBuf};
use std::process::Command;

fn reference_gnu_ld() -> Option<PathBuf> {
    let path = PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld.bfd");
    path.exists().then_some(path)
}

/// A directory holding `ld`, for `gcc -B<dir>`.
fn linker_dir(root: &Path, name: &str, target: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    bald_test_support_lld::stage_elf_linker(target, dir.join("ld")).unwrap();
    dir
}

fn compile(dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("gcc").args(["-O1", "-fno-pie", "-c"]).arg(&path).arg("-o").arg(&object).output().unwrap();
    assert!(out.status.success(), "gcc {name}: {}", String::from_utf8_lossy(&out.stderr));
    object
}

/// Links `inputs` (paths relative to `dir`, or `-Wl,` options) with the
/// linker behind `bin` through gcc, runs the program and returns stdout.
fn link_and_run(dir: &Path, bin: &Path, out: &str, inputs: &[&str]) -> String {
    let output = dir.join(out);
    let link = Command::new("gcc")
        .current_dir(dir)
        .arg(format!("-B{}", bin.display()))
        .arg("-no-pie")
        .args(inputs)
        .arg("-o")
        .arg(&output)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert!(link.status.success(), "link {out} {inputs:?}: {}", String::from_utf8_lossy(&link.stderr));
    let run = Command::new(&output).output().unwrap();
    assert!(run.status.success(), "{out} exited with {:?}", run.status);
    String::from_utf8(run.stdout).unwrap()
}

/// a `PROVIDE(sym = ...)` defines `sym` only while `sym` is still undefined
/// when ld reaches it. A script assignment or `--defsym` that already
/// defined `sym` earlier wins; the later PROVIDE does nothing. GNU ld 2.44
/// gives `x=1` for every case below; LLD 23.1.1 gives `x=1` for the first
/// three (it rejects GNU's default script used by the fourth). `x =
/// DEFINED(x) ? x + 10 : 20; PROVIDE(x = 2);` is the same defect: GNU gives
/// 20, bald 2.
#[test]
fn a34_fixregress15_01_provide_after_a_definition_of_the_same_name_stays_inactive() {
    if !available("gcc") {
        eprintln!("skipping: gcc is not available");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    compile(
        dir,
        "main.c",
        "#include <stdio.h>\nextern char x[];\nint main(void) { printf(\"x=%ld\\n\", (long)x); return 0; }\n",
    );
    std::fs::write(dir.join("both.ld"), "x = 1;\nPROVIDE(x = 2);\n").unwrap();
    std::fs::write(dir.join("define.ld"), "x = 1;\n").unwrap();
    std::fs::write(dir.join("provide.ld"), "PROVIDE(x = 2);\n").unwrap();
    let verbose = Command::new("ld").arg("--verbose").output().unwrap();
    let verbose = String::from_utf8(verbose.stdout).unwrap();
    let mut lines = verbose.lines().skip_while(|line| !line.starts_with("=====")).skip(1);
    let default: Vec<&str> = lines.by_ref().take_while(|line| !line.starts_with("=====")).collect();
    assert!(default.contains(&"SECTIONS"), "ld --verbose prints its default script");
    let full = default.join("\n").replacen("\nSECTIONS\n", "\nx = 1;\nPROVIDE(x = 2);\nSECTIONS\n", 1);
    std::fs::write(dir.join("full.ld"), full).unwrap();
    let cases: [&[&str]; 4] = [
        &["main.o", "both.ld"],
        &["main.o", "-Wl,--defsym=x=1", "provide.ld"],
        &["main.o", "define.ld", "provide.ld"],
        &["main.o", "-Wl,-T,full.ld"],
    ];
    let bald = linker_dir(dir, "bald-bin", &bald_bfd_executable());
    let gnu = reference_gnu_ld().map(|path| linker_dir(dir, "gnu-bin", &path));
    for (index, inputs) in cases.iter().enumerate() {
        if let Some(gnu) = &gnu {
            assert_eq!(link_and_run(dir, gnu, &format!("gnu{index}"), inputs), "x=1\n", "GNU ld 2.44 {inputs:?}");
        }
        assert_eq!(
            link_and_run(dir, &bald, &format!("bald{index}"), inputs),
            "x=1\n",
            "{inputs:?}: the earlier definition must win over the later PROVIDE (GNU ld 2.44 and LLD 23: x=1)"
        );
    }
}
