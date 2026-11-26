//! i386 and PowerPC64 TLS sequences: what relaxes, and the resolver calls,
//! `tls_index` setups and initial-exec loads a rewrite must keep.

use crate::support::{assembly_image, link_assembly, ready};
use bald_test_support_host_tools::asm_links::AsmLinks;

const I386: &str = "i386-linux-gnu";
const PPC64LE: &str = "powerpc64le-linux-gnu";
const I386_TDATA: &str = ".section .tdata,\"awT\",@progbits\n.type var,@tls_object\nvar:.long 1\n";
const PPC64_TDATA: &str = ".section .tdata,\"awT\",@progbits\n.globl var\n.type var,@tls_object\nvar:.long 1\n";

#[test]
fn i386_negated_tls_offset_adds_the_relocation_addend() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let source = format!(".text\n.globl _start\n_start: .long 7\n.reloc _start,R_386_TLS_LE_32,var\n{I386_TDATA}");
    assert_eq!(assembly_image(&t, I386, &source, &[]).words(".text")[0], 11);
}

fn i386_lea(gd: bool) -> (&'static str, usize, &'static str) {
    if gd { (".byte 0x8d,0x04,0x1d", 3, "GD") } else { (".byte 0x8d,0x83", 2, "LDM") }
}

/// No assembler relaxation: the sources write the exact REL fields and
/// relocation records, so truncation and noncanonical resolver calls stay
/// observable.
#[test]
fn i386_dynamic_tls_rewrites_keep_calls_they_do_not_recognize() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for gd in [true, false] {
        let (lea, field, family) = i386_lea(gd);
        let relocations = |callee: &str| {
            format!(
                ".reloc _start+{field},R_386_TLS_{family},var\n.reloc _start+{},R_386_PLT32,{callee}\n{I386_TDATA}",
                field + 5
            )
        };
        for (callee, addend) in [("other", -4i64), ("___tls_get_addr", 0)] {
            let source = format!(
                ".text\n.globl _start\n_start: {lea}\n.long 0\n.byte 0xe8\n.long {addend}\nret\n.globl {callee}\n{callee}: ret\n{}",
                relocations(callee)
            );
            let image = assembly_image(&t, I386, &source, &[]);
            let text = image.contents(image.expect(".text"));
            assert_eq!(text[0], 0x8d, "{family} {callee}: an unrecognized resolver call must remain intact");
            assert_eq!(text[field + 4], 0xe8, "{family} {callee}");
            let delta = i32::from_le_bytes(text[field + 5..field + 9].try_into().unwrap());
            let destination = image.symbol("_start") as i64 + field as i64 + 9 + i64::from(delta);
            assert_eq!(destination, image.symbol(callee) as i64 + addend + 4, "{family} {callee}");
        }
        let truncated = format!(
            ".text\n.globl _start\n_start: {lea}\n.long 0\n.byte 0xe8\n.byte 0\n{}",
            relocations("___tls_get_addr")
        );
        let out = link_assembly(&t, I386, &truncated, &[]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{family}: a truncated call linked");
        assert!(!stderr.contains("panicked") && !stderr.contains("internal-invariant"), "{stderr}");
    }
}

#[test]
fn i386_versioned_resolver_still_relaxes() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for gd in [true, false] {
        let (lea, field, family) = i386_lea(gd);
        let source = format!(
            ".text\n.globl _start,impl\n_start: {lea}\n.long 0\n.byte 0xe8\n.long -4\nret\n\
             .reloc _start+{field},R_386_TLS_{family},var\n.reloc _start+{},R_386_PLT32,legacy\nimpl:ret\n\
             .symver legacy, ___tls_get_addr@TEST\n.symver impl, ___tls_get_addr@TEST\n{I386_TDATA}",
            field + 5
        );
        let image = assembly_image(&t, I386, &source, &[]);
        assert_eq!(image.contents(image.expect(".text"))[..6], [0x65, 0xa1, 0, 0, 0, 0], "{family}");
    }
}

fn ppc64_words(t: &AsmLinks, body: &str) -> Vec<u32> {
    let source = format!(".text\n.abiversion 2\n.globl _start\n_start:\n{body}blr\n{PPC64_TDATA}");
    assembly_image(t, PPC64LE, &source, &[]).words(".text")
}

#[test]
fn ppc64_complete_initial_exec_sequence_still_relaxes() {
    if !ready() {
        return;
    }
    let words = ppc64_words(&AsmLinks::new(), "ld 3,var@got@tprel(2)\nadd 3,3,var@tls\n");
    assert_eq!(words[..2], [0x3c6d0000, 0x38639000]);
}

#[test]
fn ppc64_mixed_marked_and_unmarked_resolver_calls_keep_both_indices() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for kind in ["tlsgd", "tlsld"] {
        for versioned in [false, true] {
            let unmarked = if versioned { "legacy" } else { "__tls_get_addr" };
            let aliases = if versioned {
                ".globl impl\nimpl: blr\n.symver legacy, __tls_get_addr@TEST\n.symver impl, __tls_get_addr@TEST\n"
            } else {
                ""
            };
            let source = format!(
                ".text\n.abiversion 2\n.globl _start\n_start:\n\
                 addi 3,2,var@got@{kind}\nbl __tls_get_addr(var@{kind})\nnop\n\
                 addi 3,2,var@got@{kind}\nbl {unmarked}\nnop\nblr\n\
                 .globl __tls_get_addr\n__tls_get_addr: blr\n{aliases}{PPC64_TDATA}"
            );
            let words = assembly_image(&t, PPC64LE, &source, &[]).words(".text");
            for index in [0, 3] {
                assert_eq!(
                    words[index] & 0xffff0000,
                    0x38620000,
                    "{kind} {versioned}: a kept resolver needs its tls_index address"
                );
            }
            for index in [1, 4] {
                assert_eq!(
                    words[index] & 0xfc000003,
                    0x48000001,
                    "{kind} {versioned}: both resolver calls must remain"
                );
            }
        }
    }
}

#[test]
fn ppc64_initial_exec_loads_without_a_rewritable_use_are_kept() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let unmarked = "ld 3,var@got@tprel(2)\nadd 3,3,13\n";
    for (body, loads) in
        [(unmarked.to_owned(), &[0][..]), (format!("ld 3,var@got@tprel(2)\nadd 3,3,var@tls\n{unmarked}"), &[0, 2])]
    {
        let words = ppc64_words(&t, &body);
        for &index in loads {
            assert_eq!(words[index] >> 26, 58, "{body}: keep the load when its TP use cannot be rewritten");
            assert_eq!(words[index + 1], 0x7c636a14, "{body}");
        }
    }
}
