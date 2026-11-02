#![cfg(target_os = "linux")]
//! Round-3 audit findings for ELF output on the less mainstream
//! architectures, compared with LLD 23 under the ld.lld personality.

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

/// bald invoked through an `ld.lld` symlink, so the LLD personality applies.
fn ld_lld(dir: &Path) -> PathBuf {
    let lld = dir.join("ld.lld");
    if !lld.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &lld).expect("symlink ld.lld");
    }
    lld
}

fn link(dir: &Path, args: &[&str], inputs: &[&Path], out: &Path) -> Output {
    Command::new(ld_lld(dir))
        .env("BALD_CACHE", "0")
        .args(args)
        .args(inputs)
        .arg("-o")
        .arg(out)
        .output()
        .expect("run bald as ld.lld")
}

/// `(address, mnemonic and operands)` of each instruction of `symbol`.
fn function(path: &Path, symbol: &str) -> Vec<(u64, String)> {
    let out = Command::new("llvm-objdump")
        .args(["-d", "--no-show-raw-insn", &format!("--disassemble-symbols={symbol}")])
        .arg(path)
        .output()
        .expect("run llvm-objdump");
    assert!(out.status.success(), "llvm-objdump failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (addr, rest) = line.trim_start().split_once(':')?;
            let addr = u64::from_str_radix(addr, 16).ok()?;
            Some((addr, rest.split_whitespace().collect::<Vec<_>>().join(" ")))
        })
        .collect()
}

/// The branch target written as the last hexadecimal operand.
fn branch_target(insn: &str) -> Option<u64> {
    let operand = insn.split([' ', ',']).filter(|word| word.starts_with("0x")).last()?;
    u64::from_str_radix(&operand[2..], 16).ok()
}

/// A branch to an undefined weak function that nothing defines has no
/// destination; the code guards it and never takes it. LLD 23 resolves
/// every 64-bit PowerPC branch to such a symbol, the conditional
/// `R_PPC64_REL14` included, to the branch itself (`bf 2, .`), as bald
/// does for `bl`/`b` (`R_PPC64_REL24`). For the conditional form bald
/// (static, `-no-pie` and `-pie`; little- and big-endian ELFv2) instead
/// branches to a long-branch thunk it plans for the unreachable address 0
/// (`addis 12, 2, ..; addi 12, 12, ..; mtctr 12; bctr`), so the output
/// gains code LLD does not write and a taken branch jumps to address 0
/// rather than spinning in place. Incomplete repair of F1683, which only
/// stopped refusing the link.
#[test]
fn ppc64_conditional_branch_to_unresolved_weak_branches_to_itself() {
    if !tools(&["clang", "llvm-objdump"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = ".abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n\
                  0: addis 2,12,.TOC.-0b@ha\n addi 2,2,.TOC.-0b@l\n .localentry _start,.-0b\n\
                  cmpdi 3,0\n bne wk\n blr\n.size _start, .-_start\n.weak wk\n";
    for triple in ["powerpc64le-linux-gnu", "powerpc64-linux-gnu"] {
        let obj = assemble(dir.path(), triple, "weak.s", source);
        for mode in ["-static", "-no-pie", "-pie"] {
            let image = dir.path().join("weak.out");
            let out = link(dir.path(), &[mode], &[&obj], &image);
            assert!(out.status.success(), "{triple} {mode}: {}", String::from_utf8_lossy(&out.stderr));
            let insns = function(&image, "_start");
            let (addr, insn) = insns.iter().find(|(_, insn)| insn.starts_with("bf ")).expect("conditional branch");
            assert_eq!(
                branch_target(insn),
                Some(*addr),
                "{triple} {mode}: `bne wk` should branch to itself as LLD's does, got `{insn}` at {addr:#x}"
            );
        }
    }
}

/// The same rule on 32-bit PowerPC: LLD 23 resolves a branch to an
/// unresolved undefined weak function to the branch itself (its
/// `getRelocTargetVA` uses the place for EM_PPC), conditional `R_PPC_REL14`
/// forms included. bald does so for `R_PPC_REL24`, but its `R_PPC_REL14`
/// path computes `0 - P` and skips the range check when the callee is
/// absent, so the 16-bit field silently keeps the low bits of an
/// out-of-range displacement: `beq wk` at 0x10010008 becomes `bt 2,
/// 0x10010000`, a branch into unrelated code (here the start of `.text`).
#[test]
fn ppc32_conditional_branch_to_unresolved_weak_branches_to_itself() {
    if !tools(&["clang", "llvm-objdump"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = ".text\n.globl _start\n.type _start,@function\n_start:\n nop\n nop\n beq wk\n bdnz wk\n\
                  bne+ wk\n blr\n.size _start, .-_start\n.weak wk\n";
    let obj = assemble(dir.path(), "powerpc-linux-gnu", "weak.s", source);
    for mode in ["-static", "-pie"] {
        let image = dir.path().join("weak.out");
        let out = link(dir.path(), &[mode], &[&obj], &image);
        assert!(out.status.success(), "{mode}: {}", String::from_utf8_lossy(&out.stderr));
        let insns = function(&image, "_start");
        let branches: Vec<_> = insns.iter().filter(|(_, insn)| branch_target(insn).is_some()).collect();
        assert_eq!(branches.len(), 3, "{mode}: {insns:?}");
        for (addr, insn) in branches {
            assert_eq!(
                branch_target(insn),
                Some(*addr),
                "{mode}: a conditional branch to the unresolved weak `wk` should branch to itself as \
                 LLD's does, got `{insn}` at {addr:#x}"
            );
        }
    }
}

/// LLD 23 treats a 64-bit PowerPC conditional branch (`R_PPC64_REL14`)
/// to a function reached through a PLT stub exactly like a `bl`: the stub
/// saves r2, so a `nop` must follow for the `ld 2, 24(1)` that restores
/// it ("call to g lacks nop, can't restore toc" otherwise), unless the
/// symbol is defined in the branching file. bald decides instead by
/// where the callee is defined, which breaks both ways:
/// - a branch followed by its `nop` is refused ("ppc64 conditional branch
///   requires a TOC interworking stub") when it names a static
///   executable's IFUNC (`.iplt` stub) or, in a shared library, a
///   preemptible function another object defines; LLD links both and
///   rewrites the `nop` to `ld 2, 24(1)`;
/// - a branch with no `nop` after it to a function imported from a shared
///   library is linked through the PLT stub with nothing to restore r2,
///   which LLD refuses.
///
/// Over-reach of 749b4bf30 ("Check PPC64 cross-object TOC branches") and
/// incomplete repair of F872, whose rule bald applies to `R_PPC64_REL24`.
#[test]
fn ppc64_conditional_branch_through_plt_stub_follows_the_nop_rule() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let triple = "powerpc64le-linux-gnu";
    let caller = |nop: &str, name: &str| {
        let source = format!(
            ".abiversion 2\n.text\n.globl _start\n.type _start, @function\n_start: cmpd 3, 3\n\
             beq 0, {name}\n{nop}\nblr\n"
        );
        assemble(dir.path(), triple, &format!("caller_{name}_{}.s", nop.len()), &source)
    };
    let ifunc = assemble(
        dir.path(),
        triple,
        "ifunc.s",
        ".abiversion 2\n.text\n.globl fifn\n.type fifn,@gnu_indirect_function\nfifn: blr\n",
    );
    let callee = assemble(dir.path(), triple, "g.s", ".abiversion 2\n.text\n.globl g\n.type g, @function\ng: blr\n");
    let library = dir.path().join("libg.so");
    let out = link(dir.path(), &["-shared", "-soname", "libg.so"], &[&callee], &library);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let image = dir.path().join("out");

    // Accepted by LLD 23: the nop becomes `ld 2, 24(1)`.
    let with_nop_ifunc = caller("nop", "fifn");
    let out = link(dir.path(), &["-static"], &[&with_nop_ifunc, &ifunc], &image);
    assert!(
        out.status.success(),
        "static `beq fifn; nop` to an IFUNC was refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let insns = function(&image, "_start");
    assert!(insns.iter().any(|(_, insn)| insn == "ld 2, 24(1)"), "the nop must restore r2: {insns:?}");
    let with_nop_g = caller("nop", "g");
    let out = link(dir.path(), &["-shared"], &[&with_nop_g, &callee], &image);
    assert!(
        out.status.success(),
        "-shared `beq g; nop` to a preemptible g from another object was refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Refused by LLD 23: nothing restores the r2 the PLT stub saves.
    let without_nop = caller("", "g");
    for mode in ["-shared", "-pie"] {
        let out = link(dir.path(), &[mode], &[&without_nop, &library], &image);
        assert!(
            !out.status.success(),
            "{mode}: `beq g` with no nop after it to a shared library's g was linked through its PLT \
             stub with nothing to restore r2"
        );
    }
}

/// LLD 23 lets a 64-bit PowerPC call through a PLT stub omit the `nop`
/// after it when the callee is defined in the calling file
/// (`rel.sym->file == file`: "gcc/gfortran 5.4, 6.3 and earlier versions do
/// not add nop for recursive calls even if the function is preemptible"),
/// so a `-shared` library whose `g` calls its own preemptible `f` with a
/// bare `bl f` links. bald (F872's repair) accepts only a call whose site
/// lies inside the callee's own sized body and refuses the rest of the
/// same file with "lacks a `nop` after it", including a recursive call in
/// a function without `.size`.
#[test]
fn ppc64_nopless_call_to_same_file_preemptible_function_links() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = ".abiversion 2\n.text\n.globl f\n.type f, @function\nf:\n0: addis 2,12,.TOC.-0b@ha\n\
                  addi 2,2,.TOC.-0b@l\n.localentry f, .-f\ncmpdi 3, 0\nblr\n.size f, .-f\n\
                  .globl g\n.type g, @function\ng:\n0: addis 2,12,.TOC.-0b@ha\naddi 2,2,.TOC.-0b@l\n\
                  .localentry g, .-g\nbl f\nblr\n.size g, .-g\n";
    let obj = assemble(dir.path(), "powerpc64le-linux-gnu", "same.s", source);
    let image = dir.path().join("lib.so");
    let out = link(dir.path(), &["-shared"], &[&obj], &image);
    assert!(
        out.status.success(),
        "a nop-less `bl f` to a preemptible f of the same file was refused: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An `STT_TLS` symbol's value is its offset from the start of the TLS
/// segment, which is negative for a thread-local label placed before it;
/// in ELF32 output it is that offset wrapped to 32 bits. Clang's RISC-V
/// TLS descriptor sequences (`-mtls-dialect=desc`) label their `auipc`
/// with a local `STT_TLS` `.Ltlsdesc_hi0` in `.text`, which LLD 23 keeps in
/// `.symtab` (riscv32: `0xffffefe8`). bald fails every riscv32 link of
/// such code under the ld.lld personality (`-shared`, `-pie`, `-static`)
/// with "internal-invariant: symbol value does not fit the ELF32
/// representation", while the same riscv64 link works. The symbol-table
/// writer refuses any negative TLS offset in ELF32 output, so a
/// hand-written thread-local label in `.text` fails the same way on every
/// 32-bit target and in GNU mode too (GNU ld 2.44 `-m elf_i386` writes
/// the wrapped value).
#[test]
fn elf32_thread_local_label_below_the_tls_segment_is_written_wrapped() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let src = dir.path().join("desc.c");
    std::fs::write(&src, "__thread int tl = 4;\nint f(void) { return tl; }\n").expect("write source");
    let obj = dir.path().join("desc.o");
    let out = Command::new("clang")
        .args(["--target=riscv32-linux-gnu", "-O2", "-fPIC", "-mtls-dialect=desc", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run clang");
    if !out.status.success() {
        eprintln!("skipping: clang cannot build riscv32 TLS descriptors: {}", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let image = dir.path().join("desc.out");
    for mode in [&["-shared"][..], &["-pie", "-e", "f"][..], &["-static", "-e", "f"][..]] {
        let out = link(dir.path(), mode, &[&obj], &image);
        assert!(
            out.status.success(),
            "riscv32 {mode:?} with a TLS descriptor sequence: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let label = assemble(
        dir.path(),
        "i386-linux-gnu",
        "label.s",
        ".text\n.globl f\nf: nop\n.type loc,@tls_object\nloc: nop\n\
         .section .tdata,\"awT\",@progbits\n.globl tl\n.type tl,@tls_object\ntl: .long 1\n",
    );
    let gnu = dir.path().join("ld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &gnu).expect("symlink ld");
    let out = Command::new(&gnu)
        .env("BALD_CACHE", "0")
        .args(["-m", "elf_i386", "-shared"])
        .arg(&label)
        .arg("-o")
        .arg(&image)
        .output()
        .expect("run bald as ld");
    assert!(out.status.success(), "i386 GNU mode: {}", String::from_utf8_lossy(&out.stderr));
    let symbols = Command::new("llvm-readelf").arg("-s").arg(&image).output().expect("run llvm-readelf");
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    let value = symbols.lines().find(|line| line.ends_with(" loc")).and_then(|line| line.split_whitespace().nth(1));
    assert!(
        value.is_some_and(|value| value.starts_with("ffff")),
        "`loc` should hold a wrapped negative offset:\n{symbols}"
    );
}
