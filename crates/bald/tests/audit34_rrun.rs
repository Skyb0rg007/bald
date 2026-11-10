#![cfg(target_os = "linux")]
//! Round-34 RRUN (round 13, strict criteria): relocatable (`-r`) links whose
//! results are consumed by a second (final) link. Random multi-file C/C++
//! programs were split into groups, partially linked by bald (both
//! personalities), GNU ld 2.42/2.44 and LLD 23, final-linked by each linker,
//! then run (natively or under qemu-user) and their debug information read
//! back, and compared against a direct final link of the original objects.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-rrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn have(tools: &[&str]) -> bool {
    tools.iter().all(|tool| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()))
}

/// `ld` (GNU personality) or `ld.lld` naming bald.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> String {
    let out = Command::new(program).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {}: {}",
        program.display(),
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).lines().take(6).collect::<Vec<_>>().join("\n")
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Address of the `.symtab` symbol `name` (the first one llvm-nm lists).
fn symbol_address(dir: &Path, exe: &str, name: &str) -> String {
    let nm = run(dir, Path::new("llvm-nm"), &[exe]);
    let address = nm
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[2] == name).then(|| fields[0].to_string())
        })
        .unwrap_or_else(|| panic!("{name} missing from {exe}:\n{nm}"));
    format!("0x{address}")
}

/// Severity: wrong-output (category C: debug consumers misread the output).
/// Reference: GNU ld 2.42 and 2.44 (`riscv64-linux-gnu-ld -r --gc-sections`)
/// drop the local symbols of an input section that garbage collection
/// removes, and neutralize the debug relocations that reference them; LLD 23
/// does the same. Only a discarded COMDAT/linkonce duplicate has a "twin"
/// whose kept copy may take over such references.
/// Repro: riscv64 `f0.c` (no `-g`) defines a used `static helper`; `f1.c`
/// (`clang -g -O1 -ffunction-sections`) defines a different `static helper`
/// only reachable from the unrooted `unused1`; both sit in input sections
/// named `.text.helper`. `ld -r --gc-sections -u main f0.o f1.o` (GNU
/// personality) collects f1's `.text.helper`, but its assembler-local
/// labels (`.Lfunc_begin0`, line-table labels, which RISC-V keeps as symbols
/// because of relaxation) are re-homed into f0's surviving `.text.helper`
/// at their old offsets, and the debug relocations through them follow. In
/// any final link of that object, `.debug_info`/`.debug_line` describe f0's
/// `helper` as f1.c line 3: llvm-addr2line/llvm-symbolizer (sanitizer
/// reports) and gdb (`break f1.c:3`, backtraces, `list`) show the wrong
/// source for that code; with the reference `-r` it has no line info.
/// Offending function: `crates/bald-output-rel-plan/src/lib.rs` `plan`
/// (local-symbol loop: for `EM_RISCV`/`EM_LOONGARCH` a local in a `DROPPED`
/// section takes `survivors.find(..)`, whose name-only fallback matches an
/// ordinary same-named section; the section-symbol path below guards the
/// same lookup with the COMDAT/linkonce `twin` test, this path does not).
#[test]
fn gnu_riscv_partial_gc_does_not_move_collected_locals_into_a_same_named_section() {
    if !have(&["clang", "llvm-nm", "llvm-addr2line"]) {
        return;
    }
    let dir = scratch("gc-locals");
    std::fs::write(
        dir.join("f0.c"),
        "__attribute__((noinline)) static unsigned helper(unsigned x) { return x * 7u + 1u; }\n\
         int main(int argc, char **argv) { (void)argv; return (int)helper((unsigned)argc); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("f1.c"),
        "__attribute__((noinline)) static unsigned helper(unsigned x)\n{\n  return x * 3u + 2u;\n}\n\
         unsigned unused1(unsigned x) { return helper(x) + 1; }\n",
    )
    .unwrap();
    let clang = Path::new("clang");
    let target = "--target=riscv64-linux-gnu";
    run(&dir, clang, &[target, "-O1", "-ffunction-sections", "-c", "f0.c", "-o", "f0.o"]);
    run(&dir, clang, &[target, "-O1", "-g", "-ffunction-sections", "-c", "f1.c", "-o", "f1.o"]);
    let ld = driver(&dir, "ld");
    run(&dir, &ld, &["-m", "elf64lriscv", "-r", "--gc-sections", "-u", "main", "f0.o", "f1.o", "-o", "r.o"]);
    run(&dir, &ld, &["-m", "elf64lriscv", "-static", "-e", "main", "r.o", "-o", "a.out"]);
    let helper = symbol_address(&dir, "a.out", "helper");
    let line = run(&dir, Path::new("llvm-addr2line"), &["-e", "a.out", &helper]);
    assert!(
        !line.contains("f1.c"),
        "f0's helper at {helper} is described by the collected f1.c helper's debug info: {}",
        line.trim()
    );
}

/// An elected duplicate, unlike a collected ordinary section, has a real
/// matching twin. Its local debug reference must still reach that copy.
#[test]
fn gnu_riscv_partial_comdat_keeps_debug_reference_to_matching_local_twin() {
    if !have(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = scratch("comdat-locals");
    let member = ".section .text.foo,\"axG\",@progbits,foo,comdat\n\
                  .global foo\n.type foo,@function\nfoo:\n\
                  .local inner\ninner:\nret\n";
    std::fs::write(dir.join("a.s"), member).unwrap();
    std::fs::write(dir.join("b.s"), format!("{member}.section .debug_proof,\"\",@progbits\n.quad inner\n")).unwrap();
    for name in ["a", "b"] {
        run(
            &dir,
            Path::new("clang"),
            &["--target=riscv64-linux-gnu", "-c", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    let ld = driver(&dir, "ld");
    run(&dir, &ld, &["-m", "elf64lriscv", "-r", "a.o", "b.o", "-o", "r.o"]);
    let relocs = run(&dir, Path::new("llvm-readelf"), &["--relocations", "r.o"]);
    assert!(
        relocs.lines().any(|line| line.contains("R_RISCV_64") && line.contains("inner + 0")),
        "the duplicate's debug reference lost its matching local twin:\n{relocs}"
    );
}
