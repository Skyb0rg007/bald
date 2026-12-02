#![cfg(target_os = "linux")]
//! GNU ld 2.44's RISC-V, SPARC and LoongArch back ends set
//! `elf_backend_want_plt_sym`, defining `_PROCEDURE_LINKAGE_TABLE_` at the
//! start of `.plt` in a dynamic link.

use bald_test_support_base::bald_bfd_executable;
use std::process::Command;

#[test]
fn gnu_riscv_defines_procedure_linkage_table_at_the_plt() {
    let dir = std::env::temp_dir().join(format!("bald-riscv-plt-symbol-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |program: &str, args: &[&str]| {
        let out = Command::new(program).current_dir(&dir).env("BALD_CACHE", "0").args(args).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::write(dir.join("l.s"), ".globl f\nf: ret\n").unwrap();
    std::fs::write(dir.join("m.s"), ".globl _start\n_start: call f@plt\nla a0, _PROCEDURE_LINKAGE_TABLE_\n").unwrap();
    for name in ["l", "m"] {
        run(
            "llvm-mc",
            &["-triple=riscv64-linux-gnu", "-filetype=obj", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    let bald = bald_bfd_executable();
    let bald = bald.to_str().unwrap();
    run(bald, &["-flavor", "ld.bfd", "-shared", "l.o", "-o", "l.so"]);
    run(bald, &["-flavor", "ld.bfd", "m.o", "./l.so", "-o", "out"]);
    let symbols = run("readelf", &["-sW", "out"]);
    let value = symbols
        .lines()
        .find(|line| line.ends_with(" _PROCEDURE_LINKAGE_TABLE_"))
        .and_then(|line| line.split_whitespace().nth(1))
        .expect(&symbols)
        .to_string();
    let sections = run("readelf", &["-SW", "out"]);
    let plt = sections.lines().find(|line| line.contains(" .plt ")).expect(&sections);
    assert!(plt.contains(&value), "{value} vs {plt}");
}
