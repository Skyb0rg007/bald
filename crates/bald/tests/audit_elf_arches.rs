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
    let triple = "thumbv6m-none-eabi";
    let cases: [(&str, &str, &[&str], &[&str]); 2] = [
        ("plt", "extern int ext(int);\nint f(int x) { return ext(x) + 1; }\n", &["-fPIC"], &["-shared"]),
        (
            "iplt",
            "static int impl(int x) { return x + 1; }\n\
             static int (*resolve(void))(int) { return impl; }\n\
             int ifn(int x) __attribute__((ifunc(\"resolve\")));\n\
             int _start(void) { return ifn(3); }\n",
            &[],
            &["-static", "-e", "_start"],
        ),
    ];
    for (section, source, cflags, ldflags) in cases {
        let obj = clang(dir.path(), triple, &format!("{section}.c"), source, cflags);
        let out_path = dir.path().join(format!("{section}.out"));
        let out = bald(ldflags, &[&obj], &out_path);
        if !out.status.success() {
            // Refusing the link, as GNU ld does, is acceptable.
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
    for (triple, insn) in [
        ("powerpc64le-linux-gnu", "beq 0, T"),
        ("powerpc64-linux-gnu", "beq 0, T"),
        ("powerpc64le-linux-gnu", "beq+ 0, T"),
        ("powerpc64le-linux-gnu", "b T"),
    ] {
        let obj = assemble(dir.path(), triple, "branch.s", &format!(".text\n{insn}\n"));
        let out_path = dir.path().join("branch.out");
        let out = Command::new(&lld)
            .env("BALD_CACHE", "0")
            .args(["-e", "0", "-Ttext=0x10010000", "--defsym=T=0x10010102"])
            .arg(&obj)
            .arg("-o")
            .arg(&out_path)
            .output()
            .expect("run bald as ld.lld");
        assert!(
            !out.status.success(),
            "{triple} `{insn}` to 0x10010102 linked; the branch cannot reach a target that is not \
             4-byte aligned"
        );
    }
}
