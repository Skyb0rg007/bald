//! Script constants stored in narrow PIC data words, compared with LLD 23
//! and the cross GNU ld, with refusal controls.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have, works};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const SCRIPT_HEAD: &str = "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) }";

enum Expect {
    Fails,
    Links,
    /// `.data` starts with these bytes.
    Data(Vec<u8>),
    /// `.data` starts with `_end - _start` as two little-endian halves.
    KernelSize,
}

/// The reference linker for `arch`, or `None` when the cross GNU ld is missing.
fn reference(arch: &str, lld: bool) -> Option<PathBuf> {
    if lld {
        return Some(reference_lld_path(Flavor::LdLld));
    }
    if arch == "x86_64" {
        let gnu = gnu_ld();
        if gnu.is_file() {
            return Some(gnu);
        }
        eprintln!("skipping: {} missing", gnu.display());
        return None;
    }
    let gnu = format!("{arch}-linux-gnu-ld");
    if works(&gnu, &["--version"]) {
        Some(PathBuf::from(gnu))
    } else {
        eprintln!("skipping: {gnu} missing");
        None
    }
}

/// Links `source` with `script` by the reference and by bald, each
/// meeting `expect`; neither output may carry dynamic relocations.
fn links(t: &AsmLinks, arch: &str, lld: bool, flags: &[&str], source: &str, script: &str, expect: &Expect) {
    let object = t.obj_for("a", &format!("{arch}-linux-gnu"), &[], source);
    t.write("s.ld", script);
    let Some(reference) = reference(arch, lld) else { return };
    for linker in [reference, t.bald(if lld { "ld.lld" } else { "ld" })] {
        let why = format!("{arch} lld={lld} {flags:?} {}", linker.display());
        let output = t.link(&linker, &[flags, &["-T", "s.ld", &object]].concat());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), !matches!(expect, Expect::Fails), "{why}: {stderr}");
        let expected = match expect {
            Expect::Fails | Expect::Links => continue,
            Expect::Data(bytes) => bytes.clone(),
            Expect::KernelSize => {
                let image = Image::read(&t.path("out"));
                let delta = image.symbol("_end") - image.symbol("_start");
                [(delta as u32).to_le_bytes(), ((delta >> 32) as u32).to_le_bytes()].concat()
            }
        };
        let image = Image::read(&t.path("out"));
        assert_eq!(image.contents(image.expect(".data"))[..expected.len()], expected[..], "{why}");
        for name in [".rela.dyn", ".rel.dyn"] {
            assert!(!image.has(name) || image.expect(name).size == 0, "{why}: {name}");
        }
    }
}

/// PIC narrow script constants: absolute values and kernel-image-header
/// sizes split into 32-bit halves need no dynamic relocation. A text of
/// `.long 0` forces a known size even with RISC-V compressed instructions.
#[test]
fn narrow_script_constants_and_kernel_image_sizes_link_without_relocations() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = ".text\n.globl _start\n_start: .long 0\n.data\n.long sz_lo\n.long sz_hi\n";
    for arch in ["aarch64", "riscv64"] {
        for lld in [false, true] {
            let modes: &[&[&str]] = if lld {
                &[&["-pie"], &["-shared", "-Bsymbolic"]]
            } else {
                &[&["-pie"], &["-shared", "-Bsymbolic"], &["-shared"]]
            };
            for mode in modes {
                for (expression, expect) in [
                    ("0x1234", Expect::Data([0x1234u32.to_le_bytes(), [0; 4]].concat())),
                    ("(_end - _start)", Expect::KernelSize),
                ] {
                    let script = format!(
                        "{SCRIPT_HEAD} _end = .; sz_lo = ({expression}) & 0xffffffff; sz_hi = ({expression}) >> 32; }}"
                    );
                    links(&t, arch, lld, mode, source, &script, &expect);
                }
            }
        }
    }
}

/// Moving values (a section address) and, under LLD, preemptible values
/// still need a refused narrow relocation.
#[test]
fn moving_and_preemptible_narrow_script_values_are_refused() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = ".text\n.globl _start\n_start: .long 0\n.data\n.long sz_lo\n";
    for arch in ["aarch64", "riscv64"] {
        for lld in [false, true] {
            let script = format!("{SCRIPT_HEAD} sz_lo = _start; }}");
            links(&t, arch, lld, &["-shared", "-Bsymbolic"], source, &script, &Expect::Fails);
        }
        let script = format!("{SCRIPT_HEAD} sz_lo = 0x1234; }}");
        links(&t, arch, true, &["-shared"], source, &script, &Expect::Fails);
    }
}

#[test]
fn x86_64_gnu_still_refuses_a_narrow_script_constant() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = ".text\n.globl _start\n_start: ret\n.data\n.long sz_lo\n";
    let script = format!("{SCRIPT_HEAD} sz_lo = 0x1234; }}");
    links(&t, "x86_64", false, &["-shared", "-Bsymbolic"], source, &script, &Expect::Fails);
}

/// A field in a section `--gc-sections` drops does not trigger a late refusal.
#[test]
fn collected_narrow_fields_are_not_refused() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = ".text\n.globl _start\n_start: .long 0\n.section .dead,\"a\"\n.long sz_lo\n";
    let script = "ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text) } .dead : { *(.dead) } sz_lo = _start; }";
    for arch in ["aarch64", "riscv64"] {
        links(&t, arch, false, &["-pie", "--gc-sections"], source, script, &Expect::Links);
    }
}
