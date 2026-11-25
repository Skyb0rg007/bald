#![cfg(target_os = "linux")]
//! Audit findings for ELF output on the less mainstream architectures
//! (32-bit ARM M-profile, ppc, s390x, sparc64, LoongArch, ...).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn clang(dir: &Path, triple: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    let out = Command::new("clang")
        .arg(format!("--target={triple}"))
        .args(["-O2", "-ffreestanding", "-fno-builtin", "-nostdlib", "-fno-asynchronous-unwind-tables"])
        .args(flags)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang failed: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn bald(args: &[&str], inputs: &[&Path], out: &Path) -> Output {
    Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .args(args)
        .args(inputs)
        .arg("-o")
        .arg(out)
        .output()
        .expect("run bald")
}

/// The instructions of `section` disassembled for `triple`, one per line,
/// with literal words (`.word`) left out.
fn disassemble(path: &Path, triple: &str, section: &str) -> Vec<String> {
    let out = Command::new("llvm-objdump")
        .arg(format!("--triple={triple}"))
        .args(["-d", "--no-show-raw-insn", "-j", section])
        .arg(path)
        .output()
        .expect("run llvm-objdump");
    assert!(out.status.success(), "llvm-objdump failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.trim_start().split(':').next().is_some_and(|a| u64::from_str_radix(a, 16).is_ok()))
        .filter(|line| !line.contains(".word") && !line.contains(".short") && !line.contains(".byte"))
        .map(str::to_owned)
        .collect()
}

/// An ARMv6-M (Cortex-M0/M0+/M1) core executes only Thumb-1 plus BL, MRS,
/// MSR and the barriers: no MOVW/MOVT and no 32-bit Thumb-2 loads. GNU ld
/// builds Thumb-only PLT entries just for cores with Thumb-2 and refuses
/// ("thumb-1 mode PLT generation not currently supported") when the
/// attributes say Thumb-1 only. bald writes its Thumb-2 sequence
/// (`movw`/`movt`/`add`/`ldr.w pc`, `ldr.w lr` in PLT0) for both the
/// shared library's `.plt` and a static executable's IFUNC `.iplt` of
/// ARMv6-M objects, though its range thunks for the same objects already
/// use the ARMv6-M `push`/`ldr`/`pop {r0, pc}` form. Every call through
/// such an entry faults with an undefined instruction on the core the code
/// was built for (qemu `-cpu cortex-m0` stops with SIGILL in the PLT). The
/// link must either be refused, as GNU ld does, or use only instructions
/// ARMv6-M has.
#[test]
fn armv6m_plt_and_iplt_entries_use_only_thumb1_instructions() {
    if !tools(&["clang", "llvm-objdump"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    for triple in ["thumbv6m-none-eabi", "thumbv8m.base-none-eabi", "thumbv7m-none-eabi"] {
        let cases: [(&str, &str, &[&str], &[&str]); 2] = [
            ("plt", "extern int ext(int);\nint f(int x) { return ext(x) + 1; }\n", &["-fPIC"], &["-shared"]),
            (
                "iplt",
                ".syntax unified\n.thumb\n.text\n.globl _start,ifn,resolve\n\
                 .type impl,%function\n.thumb_func\nimpl: adds r0, #1\n bx lr\n\
                 .type resolve,%function\n.thumb_func\nresolve: ldr r0, 1f\n bx lr\n\
                 .p2align 2\n1: .word impl\n\
                 .type ifn,%gnu_indirect_function\n.set ifn,resolve\n\
                 .type _start,%function\n.thumb_func\n_start: bl ifn\n bx lr\n",
                &[],
                &["-static", "-e", "_start"],
            ),
        ];
        for (section, source, cflags, ldflags) in cases {
            let obj = if section == "iplt" {
                let arch = match triple {
                    "thumbv6m-none-eabi" => "armv6-m",
                    "thumbv8m.base-none-eabi" => "armv8-m.base",
                    _ => "armv7-m",
                };
                assemble(dir.path(), triple, "iplt.s", &format!(".arch {arch}\n{source}"))
            } else {
                clang(dir.path(), triple, "plt.c", source, cflags)
            };
            let out_path = dir.path().join(format!("{section}.out"));
            let out = bald(ldflags, &[&obj], &out_path);
            if !out.status.success() {
                assert_ne!(
                    triple,
                    "thumbv7m-none-eabi",
                    "Thumb-2 PLT/IPLT must remain supported: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&out.stderr).contains("Thumb-1"),
                    "unexpected refusal: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                continue;
            }
            let section_name = format!(".{section}");
            let insns = disassemble(&out_path, triple, &section_name);
            assert!(!insns.is_empty(), "{section_name}: no instructions found");
            let bad: Vec<&String> = insns.iter().filter(|line| line.contains("<unknown>")).collect();
            assert!(
                bad.is_empty(),
                "{section_name} of an ARMv6-M {} holds instructions ARMv6-M does not have:\n{}",
                if section == "plt" { "shared library" } else { "static executable" },
                bad.iter().map(|line| line.as_str()).collect::<Vec<_>>().join("\n")
            );
        }
    }
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    let out = Command::new("clang")
        .arg(format!("--target={triple}"))
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    assert!(out.status.success(), "clang failed: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// A branch encodes a word displacement: its two low bits are not stored.
/// LLD checks that the target of every PowerPC branch relocation is
/// 4-byte aligned (`improper alignment for relocation R_PPC64_REL14`), as
/// bald itself does for `R_PPC64_REL24` and for 32-bit PowerPC's
/// `R_PPC_REL14`. For the 64-bit conditional forms (`R_PPC64_REL14`,
/// `_BRTAKEN`, `_BRNTAKEN`) bald instead clears the low bits of the target
/// (`local_branch` masks with `& !3`) and links, so `beq` to an address
/// two bytes into a word silently branches to the start of that word.
/// Under the ld.lld personality the link must fail as LLD's does.
#[test]
fn ppc64_conditional_branch_to_misaligned_target_is_refused() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let lld = dir.path().join("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).expect("symlink ld.lld");
    for target in ["0x10010102", "0x10020102"] {
        for (triple, insn) in [
            ("powerpc64le-linux-gnu", "beq 0, T"),
            ("powerpc64-linux-gnu", "beq 0, T"),
            ("powerpc64le-linux-gnu", "beq+ 0, T"),
            ("powerpc64-linux-gnu", "beq- 0, T"),
            ("powerpc64le-linux-gnu", "b T"),
        ] {
            let obj = assemble(dir.path(), triple, "branch.s", &format!(".text\n{insn}\n"));
            let out_path = dir.path().join("branch.out");
            let definition = format!("--defsym=T={target}");
            let out = Command::new(&lld)
                .env("BALD_CACHE", "0")
                .args(["-e", "0", "-Ttext=0x10010000", &definition])
                .arg(&obj)
                .arg("-o")
                .arg(&out_path)
                .output()
                .expect("run bald as ld.lld");
            assert!(
                !out.status.success(),
                "{triple} `{insn}` to {target} linked; the branch cannot reach a target that is not \
             4-byte aligned"
            );
        }
    }
}
