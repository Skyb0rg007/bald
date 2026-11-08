#![cfg(target_os = "linux")]
//! Round-34 audit of relocation application and branch-range logic.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str], obj: &Path, out: &Path) -> Output {
    Command::new(driver(dir, flavor)).env("BALD_CACHE", "0").args(args).arg(obj).arg("-o").arg(out).output().unwrap()
}

/// The bytes of `section` in `image`.
fn section(image: &Path, section: &str) -> Vec<u8> {
    let bin = image.with_extension("bin");
    let out = Command::new("llvm-objcopy")
        .args(["-O", "binary", &format!("--only-section={section}")])
        .arg(image)
        .arg(&bin)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(bin).unwrap()
}

/// Severity: rejection (valid input refused), low.
///
/// Reference: LLD 23 (`AArch64::needsThunk` / `inBranchRange` accept
/// `R_AARCH64_PLT32` as a branch-like relocation) routes a PLT32 word whose
/// S + A - P does not fit in a signed 32-bit field through a range-extension
/// thunk placed in the executable section, and links. bald's ld.lld
/// personality refuses with "out of range for PREL32".
///
/// Repro: `printf '.globl _start\n.text\n_start:\n.word t@PLT - .\n' |
/// llvm-mc -triple aarch64 -filetype=obj -o a.o; ld.lld -Ttext=0x100000000
/// --defsym t=0x180000000 -e _start a.o` → LLD 23 rc 0, `.text` =
/// `08000000 00000000 50000058 00021fd6 00000080 01000000` (the word points at
/// an `ldr x16, #8; br x16` thunk to t). bald as `ld.lld`: rc 1, "relocation
/// R_AARCH64_PLT32 against `t` out of range for PREL32". The same with a real
/// function 4 GiB away (`--section-start=.far=0x100000000 -Ttext=0x210000`).
///
/// Offending code: thunk planning only considers `R_AARCH64_CALL26`/`JUMP26`
/// (`bald-output-apply-aarch64-site` `branch`, the veneer planner), so the
/// `R_AARCH64_PLT32` arm of `bald-output-apply-aarch64` `apply_with_mode`
/// range-checks the direct distance.
#[test]
fn aarch64_plt32_out_of_range_goes_through_a_thunk_as_in_lld() {
    if !have("llvm-mc") || !have("llvm-objcopy") {
        eprintln!("skip: llvm-mc or llvm-objcopy unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(dir.path(), "aarch64", "plt32", ".globl _start\n.text\n_start:\n.word t@PLT - .\n");
    let out = dir.path().join("plt32");
    let result =
        link(dir.path(), "ld.lld", &["-Ttext=0x100000000", "--defsym", "t=0x180000000", "-e", "_start"], &obj, &out);
    assert!(
        result.status.success(),
        "LLD 23 links an out-of-range R_AARCH64_PLT32 through a thunk; bald: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = section(&out, ".text");
    let word = i32::from_le_bytes(text[..4].try_into().unwrap()) as i64;
    assert!(word > 0 && (word as usize) + 4 <= text.len(), "the word points at a thunk in .text: {text:02x?}");
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: wrong-output (spurious GOT slot and dynamic relocation), low.
///
/// Reference: the LoongArch psABI general- and local-dynamic sequences are
/// `pcalau12i $a0, %gd_pc_hi20(v)` / `%ld_pc_hi20(v)` followed by
/// `addi.d $a0, $a0, %got_pc_lo12(v)`: the `R_LARCH_GOT_PC_LO12` is the low
/// half of the tls_index's address, not a request for an address GOT slot.
/// LLD 23 (and GNU ld, which records a GOT reference only for the HI20
/// forms) allocate just the tls_index pair.
///
/// Repro: `printf '.text\n.globl _start\n_start:\n pcalau12i $a0,
/// %%gd_pc_hi20(tl)\n addi.d $a0, $a0, %%got_pc_lo12(tl)\n bl
/// %%plt(__tls_get_addr)\n ret\n.globl __tls_get_addr\n__tls_get_addr:
/// ret\n.section .tbss,"awT",@nobits\ntl: .zero 8\n' | llvm-mc -triple
/// loongarch64 -filetype=obj -o lg.o; ld.lld -pie lg.o` → LLD 23: `.got` 16
/// bytes, no dynamic relocations; bald as `ld.lld`: `.got` 24 bytes and an
/// `R_LARCH_RELATIVE` filling a third slot with tl's TLS-template address
/// (`-shared`: the same extra RELATIVE; an undefined weak TLS symbol even
/// gets an `R_LARCH_64` against the TLS symbol).
///
/// Offending code: `bald-reloc-scan-loongarch64/src/lib.rs` scan arm
/// `R_LARCH_GOT_PC_LO12 ... => out.got_address(s)`, taken whatever the
/// paired HI20 is.
#[test]
fn loongarch_tls_gd_low_half_allocates_no_address_slot() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skip: llvm-mc or llvm-readelf unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "loongarch64",
        "gd",
        ".text\n.globl _start\n_start:\n pcalau12i $a0, %gd_pc_hi20(tl)\n addi.d $a0, $a0, %got_pc_lo12(tl)\n \
         bl %plt(__tls_get_addr)\n ret\n.globl __tls_get_addr\n__tls_get_addr: ret\n\
         .section .tbss,\"awT\",@nobits\ntl: .zero 8\n",
    );
    let out = dir.path().join("gd");
    let result = link(dir.path(), "ld.lld", &["-pie"], &obj, &out);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let relocations = readelf(&["-rW"], &out);
    assert!(
        !relocations.contains("R_LARCH_RELATIVE"),
        "a GD access needs only its tls_index (LLD 23 writes no dynamic relocation here):\n{relocations}"
    );
}

/// Severity: wrong-output, low (ld.lld personality).
///
/// Reference: LLD 23 `InputSectionBase::getRelocTargetVA`, `R_TPREL`: "A weak
/// undefined TLS symbol resolves to the base of the TLS block, i.e. gets a
/// value of zero" — `if (sym.isTls() && sym.isUndefWeak()) return 0`, whether
/// or not the symbol is preemptible. bald applies that only to an unbound weak
/// that is not interposable (`RelocationLayout::weak_tls` requires
/// `GF_INTERPOSABLE` clear); as soon as the executable links any shared
/// library the weak reference is loader-bindable and the local-exec field gets
/// `0 - TP`.
///
/// Repro: `printf '.globl _start\n_start: movq %%fs:tw@tpoff, %%rax\n.weak
/// tw\n.section .tbss,"awT",@nobits\n.zero 0x100\n' | llvm-mc -triple x86_64
/// -filetype=obj -o tw.o; ld.lld tw.o dl.so` (dl.so: any shared library) →
/// LLD 23 `movq %fs:0x0, %rax`; bald as `ld.lld` `movq %fs:-0x202100, %rax`.
/// Without the library both write 0. The same divergence shows on i386
/// (`%gs:SYM@ntpoff`), RISC-V (`%tprel_hi`/`%tprel_lo`) and ARM
/// (`R_ARM_TLS_LE32`, and `R_ARM_TLS_LDO32` gets `0 - block start`).
///
/// Offending code: `bald-output-apply-types/src/lib.rs`
/// `RelocationLayout::tls_symbol` / `weak_tls` (the interposable exclusion),
/// and the per-target callers in `bald-output-apply-i386`/`-arm`.
#[test]
fn x86_64_local_exec_offset_of_undefined_weak_tls_is_zero_with_a_shared_library() {
    if !have("llvm-mc") || !have("llvm-objcopy") {
        eprintln!("skip: llvm-mc or llvm-objcopy unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lib_obj = assemble(dir.path(), "x86_64", "dl", ".globl dfunc\ndfunc: ret\n");
    let lib = dir.path().join("libdl.so");
    let result = link(dir.path(), "ld.lld", &["-shared"], &lib_obj, &lib);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    for defined in [false, true] {
        let definition = if defined { "tw:" } else { "" };
        let obj = assemble(
            dir.path(),
            "x86_64",
            "tw",
            &format!(
                ".globl _start\n_start: movq %fs:tw@tpoff, %rax\n.weak tw\n\
                 .section .tbss,\"awT\",@nobits\n{definition}\n.zero 0x100\n"
            ),
        );
        for shared_library in [false, true] {
            let args = if shared_library { vec![lib.to_str().unwrap()] } else { vec![] };
            let out = dir.path().join("tw");
            let result = link(dir.path(), "ld.lld", &args, &obj, &out);
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let text = section(&out, ".text");
            // movq %fs:disp32, %rax = 64 48 8b 04 25 <disp32>
            assert_eq!(&text[..5], &[0x64, 0x48, 0x8b, 0x04, 0x25]);
            let disp = i32::from_le_bytes(text[5..9].try_into().unwrap());
            let expected = if defined { -256 } else { 0 };
            assert_eq!(disp, expected, "defined={defined}, shared_library={shared_library}");
        }
    }
}

#[test]
fn arm_undefined_weak_tls_offsets_are_zero_with_and_without_a_shared_library() {
    if !have("llvm-mc") || !have("llvm-objcopy") {
        eprintln!("skip: llvm-mc or llvm-objcopy unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lib_obj = assemble(dir.path(), "armv7", "dl", ".globl dfunc\ndfunc: .long 0\n");
    let lib = dir.path().join("libdl.so");
    let result = link(dir.path(), "ld.lld", &["-shared"], &lib_obj, &lib);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    for defined in [false, true] {
        let definition = if defined { "tw:" } else { "" };
        let obj = assemble(
            dir.path(),
            "armv7",
            "tw",
            &format!(
                ".globl _start\n_start:\n.reloc .,R_ARM_TLS_LE32,tw\n.long 0\n\
                 .reloc .,R_ARM_TLS_LDO32,tw\n.long 0\n.weak tw\n\
                 .section .tbss,\"awT\",%nobits\n{definition}\n.zero 256\n"
            ),
        );
        for shared_library in [false, true] {
            let args = if shared_library { vec![lib.to_str().unwrap()] } else { vec![] };
            let out = dir.path().join("tw");
            let result = link(dir.path(), "ld.lld", &args, &obj, &out);
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let expected = if defined { [8, 0, 0, 0, 0, 0, 0, 0] } else { [0; 8] };
            assert_eq!(section(&out, ".text"), expected, "defined={defined}, shared_library={shared_library}");
        }
    }
}

/// Severity: crash (overflow panic in builds with overflow checks), low.
///
/// Reference: GNU ld 2.42 (`-m elf_i386`) and LLD 23 link an i386
/// initial-exec load whose `@gotntpoff` carries a negative addend
/// (`R_386_TLS_GOTIE` with implicit addend -4): the field is the slot's
/// GOT offset plus the addend.
///
/// Repro: `printf '.globl _start\n_start: movl tsym@gotntpoff-4(%%ebx),
/// %%eax\n ret\n.section .tbss,"awT",@nobits\n.globl tsym\ntsym: .zero 4\n' |
/// llvm-mc -triple i386 -filetype=obj -o ie.o; ld.lld -shared ie.o` → bald
/// (debug build) panics "attempt to add with overflow" at
/// `crates/bald-output-apply-i386/src/site.rs:87`; the same at line 51 for
/// a negative `@tlsgd` addend, and `bald-output-apply-x86-64/src/tls.rs`
/// `tls_entry` has the same shape.
///
/// Offending code: `tls_offset` (bald-got-types) deliberately returns the slot
/// offset `wrapping_add_signed(addend)`, but the callers add it to `got_addr`
/// with a checked `+`, so a slot offset smaller than `-addend` overflows.
#[test]
fn i386_negative_gotie_addend_does_not_overflow() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "i386",
        "ie",
        ".globl _start\n_start: movl tsym@gotntpoff-4(%ebx), %eax\n ret\n\
         .section .tbss,\"awT\",@nobits\n.globl tsym\ntsym: .zero 4\n",
    );
    let out = dir.path().join("ie.so");
    let result = link(dir.path(), "ld.lld", &["-shared"], &obj, &out);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains("panicked"), "bald panicked: {stderr}");
    assert!(result.status.success(), "GNU ld and LLD 23 link it: {stderr}");
}

/// Severity: crash (overflow panic in builds with overflow checks), low.
/// Same root cause as `i386_negative_gotie_addend_does_not_overflow`
/// (A34-RELOC-05), in `bald-output-apply-ppc64` `Section::tls_offset_slot`:
/// ld.lld mode wraps the DTPREL slot offset by the addend, then adds it to
/// `got_addr` with a checked `+`.
///
/// Repro: `printf '.globl _start\n_start: addis 3, 2,
/// (tsym-0x100)@got@dtprel@ha\n ld 3, (tsym-0x100)@got@dtprel@l(3)\n
/// blr\n.section .tbss,"awT",@nobits\n.globl tsym\ntsym: .zero 4\n' |
/// llvm-mc -triple powerpc64le -filetype=obj -o pd.o; ld.lld -shared pd.o`
/// → LLD 23 links; bald (debug build) panics "attempt to add with overflow"
/// at `crates/bald-output-apply-ppc64/src/lib.rs:213`.
#[test]
fn ppc64_negative_got_dtprel_addend_does_not_overflow() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "powerpc64le",
        "pd",
        ".globl _start\n_start: addis 3, 2, (tsym-0x100)@got@dtprel@ha\n ld 3, (tsym-0x100)@got@dtprel@l(3)\n blr\n\
         .section .tbss,\"awT\",@nobits\n.globl tsym\ntsym: .zero 4\n",
    );
    let out = dir.path().join("pd.so");
    let result = link(dir.path(), "ld.lld", &["-shared"], &obj, &out);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains("panicked"), "bald panicked: {stderr}");
    assert!(result.status.success(), "LLD 23 links it: {stderr}");
}
