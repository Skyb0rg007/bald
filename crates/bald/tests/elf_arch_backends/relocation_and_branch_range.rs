#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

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

/// LLD 23 (`AArch64::needsThunk` / `inBranchRange` accept `R_AARCH64_PLT32` as
/// a branch-like relocation) routes a PLT32 word whose S + A - P does not fit
/// in a signed 32-bit field through a range-extension thunk placed in the
/// executable section, and links.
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

/// The LoongArch psABI general- and local-dynamic sequences are
/// `pcalau12i $a0, %gd_pc_hi20(v)` / `%ld_pc_hi20(v)` followed by
/// `addi.d $a0, $a0, %got_pc_lo12(v)`: the `R_LARCH_GOT_PC_LO12` is the low
/// half of the tls_index's address, not a request for an address GOT slot.
/// LLD 23 (and GNU ld, which records a GOT reference only for the HI20
/// forms) allocate just the tls_index pair.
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

/// LLD 23 `InputSectionBase::getRelocTargetVA`, `R_TPREL`: "A weak undefined
/// TLS symbol resolves to the base of the TLS block, i.e. gets a value of zero"
/// — `if (sym.isTls() && sym.isUndefWeak()) return 0`, whether or not the
/// symbol is preemptible.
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

/// GNU ld 2.42 (`-m elf_i386`) and LLD 23 link an i386
/// initial-exec load whose `@gotntpoff` carries a negative addend
/// (`R_386_TLS_GOTIE` with implicit addend -4): the field is the slot's
/// GOT offset plus the addend.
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

/// Ld.lld mode wraps the DTPREL slot offset by the addend, then adds it to
/// `got_addr` with a checked `+`.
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
