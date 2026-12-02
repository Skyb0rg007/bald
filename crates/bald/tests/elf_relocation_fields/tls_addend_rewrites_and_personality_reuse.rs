#![cfg(target_os = "linux")]
//! TLS symbol addends through GD, descriptor and initial-exec rewrites on
//! x86-64, i386, PPC32, PPC64 and LoongArch, decoded from linked fields
//! under bald's GNU and LLD personalities and the reference LLD; and
//! retained links that change only the personality, which must match cold
//! links.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};

const TLS: &str =
    "\n.section .tbss,\"awT\",@nobits\n.p2align 4\n.globl tv\n.type tv,@tls_object\ntv: .zero 32\n.size tv,32\n";
const NONZERO: &str = "nonzero symbol addend";

/// [`TLS`] for assemblers that spell section and symbol types with `%`.
fn percent_tls(name: &str) -> String {
    TLS.replace("@nobits", "%nobits").replace("@tls_object", "%tls_object").replace("tv", name)
}

/// bald as `ld` and `ld.lld`, and the reference LLD.
fn drivers(t: &AsmLinks) -> [PathBuf; 3] {
    [t.bald("ld.bfd"), t.bald("ld.lld"), reference_lld_path(Flavor::LdLld)]
}

fn link(t: &AsmLinks, linker: &Path, args: &[&str]) -> Image {
    t.link_to_ok(linker, "out", args, false);
    Image::read(&t.path("out"))
}

fn text_i32(image: &Image, at: usize) -> i32 {
    i32::from_le_bytes(image.contents(image.expect(".text"))[at..at + 4].try_into().unwrap())
}

/// A shared library `<name>.so` of `source`, linked by the reference LLD.
fn provider(t: &AsmLinks, target: &str, source: &str, name: &str) -> String {
    let obj = t.obj_for(name, target, &[], source);
    let library = format!("{name}.so");
    t.link_to_ok(&reference_lld_path(Flavor::LdLld), &library, &["-shared", &obj], false);
    library
}

/// The real -4 PC bias is removed before preserving the LLD symbol addend;
/// GNU deliberately drops that symbol addend on these rewrites.
#[test]
fn x86_64_gd_and_descriptor_local_exec_rewrites_apply_frontend_addends() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let [gnu, ..] = drivers(&t);
    for addend in [0, 8, -8] {
        for (gd, offset) in [(true, 12), (false, 3)] {
            let sequence = if gd {
                format!(".byte 0x66\nleaq tv{addend:+}@tlsgd(%rip),%rdi\n.word 0x6666\nrex64 call __tls_get_addr@PLT\n")
            } else {
                format!("leaq tv{addend:+}@tlsdesc(%rip),%rax\ncall *tv@tlscall(%rax)\n")
            };
            let source = format!(
                ".text\n.globl _start\n_start:\n{sequence}ret\n.globl __tls_get_addr\n__tls_get_addr: ret\n{TLS}"
            );
            let obj = t.obj("gd", &source);
            for linker in drivers(&t) {
                let value = text_i32(&link(&t, &linker, &["-no-pie", &obj]), offset);
                let expected = -32 + if linker == gnu { 0 } else { addend };
                assert_eq!(value, expected, "gd={gd} {addend} {}", linker.display());
            }
        }
    }
}

/// i386 GOTIE is rewritten to an immediate, never a neighboring slot.
#[test]
fn i386_local_gotie_uses_frontend_addends_without_a_got_load() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let [gnu, ..] = drivers(&t);
    for addend in [0, 8, -8] {
        let source = format!(".text\n.globl _start\n_start: movl tv@gotntpoff{addend:+}(%ebx),%eax\nret\n{TLS}");
        let obj = t.obj_for("gotie", "i386-linux-gnu", &[], &source);
        for linker in drivers(&t) {
            let image = link(&t, &linker, &["-no-pie", &obj]);
            assert_eq!(image.contents(image.expect(".text"))[..2], [0xc7, 0xc0], "{}", linker.display());
            let expected = -32 + if linker == gnu { 0 } else { addend };
            assert_eq!(text_i32(&image, 2), expected, "{addend} {}", linker.display());
        }
    }
}

/// PPC32 marked GD and IE follow LLD's LE rewrites with S+A.
#[test]
fn ppc32_marked_gd_and_ie_local_exec_rewrites_match_lld() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let [_, lld, reference] = drivers(&t);
    for ie in [true, false] {
        for addend in [0, 8, -8] {
            let sequence = if ie {
                format!("lwz 3,tv{addend:+}@got@tprel(30)\nadd 3,3,tv@tls\n")
            } else {
                format!("addi 3,30,tv{addend:+}@got@tlsgd\nbl __tls_get_addr(tv{addend:+}@tlsgd)\n")
            };
            let source = format!(
                ".text\n.globl _start\n_start:\n{sequence}blr\n.globl __tls_get_addr\n__tls_get_addr: blr\n{}",
                percent_tls("tv")
            );
            let obj = t.obj_for("ppc32", "powerpc-linux-gnu", &[], &source);
            let [actual, expected] = [&lld, &reference].map(|linker| {
                let image = link(&t, linker, &["-no-pie", &obj]);
                image.contents(image.expect(".text"))[..8].to_vec()
            });
            assert_eq!(actual, expected, "ie={ie} {addend}");
        }
    }
}

/// GNU descriptor-to-IE rewrites discard the symbol addend; LLD keeps its
/// documented address addend. The final load destination is decoded.
#[test]
fn x86_64_imported_descriptor_to_ie_follows_frontend_addend_policy() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let library = provider(&t, "x86_64-linux-gnu", &TLS.replace("tv", "etls"), "x86-provider");
    let obj =
        t.obj("desc", ".text\n.globl _start\n_start: leaq etls+8@tlsdesc(%rip),%rax\ncall *etls@tlscall(%rax)\nret\n");
    let [gnu, ..] = drivers(&t);
    for linker in drivers(&t) {
        let image = link(&t, &linker, &["-no-pie", &obj, &library]);
        let destination = image.expect(".text").addr.wrapping_add_signed(7 + i64::from(text_i32(&image, 3)));
        let got = image.expect(".got").addr;
        assert_eq!(destination, got + if linker == gnu { 0 } else { 8 }, "{}", linker.display());
    }
}

/// GNU PPC64 GD-to-IE must allocate and address the S+A TP slot, while the
/// unimplemented LLD addended-slot form is diagnosed explicitly.
#[test]
fn ppc64_imported_gd_to_ie_keys_the_tp_slot_by_addend() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let library =
        provider(&t, "powerpc64le-linux-gnu", &format!(".abiversion 2\n{}", percent_tls("etls")), "ppc64-provider");
    let source = ".abiversion 2\n.text\n.globl _start\n_start: addis 3,2,etls+8@got@tlsgd@ha\naddi 3,3,etls+8@got@tlsgd@l\nbl __tls_get_addr(etls@tlsgd)\nnop\nblr\n.globl __tls_get_addr\n__tls_get_addr: blr\n";
    let obj = t.obj_for("ppc64", "powerpc64le-linux-gnu", &[], source);
    let [gnu, lld, _] = drivers(&t);
    let records = link(&t, &gnu, &["-no-pie", &obj, &library]).records(".rela.dyn");
    assert!(records.iter().any(|record| record.kind == 73 && record.addend == 8), "{records:?}");
    let output = t.link_to(&lld, "out", &["-no-pie", &obj, &library], false);
    assert!(!output.status.success() && String::from_utf8_lossy(&output.stderr).contains(NONZERO));
}

/// LoongArch imported DESC-to-IE refuses unsupported addends before emitting
/// a neighboring-slot access.
#[test]
fn loongarch_imported_descriptor_addends_are_refused() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let library = provider(&t, "loongarch64-linux-gnu", &percent_tls("etls"), "loong-provider");
    let source = ".type etls,%tls_object\n.text\n.globl _start\n_start: .reloc .,R_LARCH_TLS_DESC_PC_HI20,etls+8\npcalau12i $a0,0\n.reloc .,R_LARCH_TLS_DESC_PC_LO12,etls+8\naddi.d $a0,$a0,0\n.reloc .,R_LARCH_TLS_DESC_LD,etls+8\nld.d $ra,$a0,0\n.reloc .,R_LARCH_TLS_DESC_CALL,etls+8\njirl $ra,$ra,0\n";
    let obj = t.obj_for("loong", "loongarch64-linux-gnu", &[], source);
    for linker in &drivers(&t)[..2] {
        let output = t.link_to(linker, "out", &["-no-pie", &obj, &library], false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(NONZERO), "{}: {stderr}", linker.display());
    }
}

/// Link `args` retained into one output under one personality, then the
/// other, and compare `section` with a cold link under the second, in both
/// directions. Only argv[0] changes, forcing a full retained relink rather
/// than a null-link shortcut.
fn personality_toggles(t: &AsmLinks, args: &[&str], section: &str, what: &str) {
    let [gnu, lld, _] = drivers(t);
    for (n, (first, second)) in [(&gnu, &lld), (&lld, &gnu)].into_iter().enumerate() {
        let _ = std::fs::remove_dir_all(t.path("cache"));
        let output = format!("reuse-{n}");
        t.link_to_ok(first, &output, args, true);
        t.link_to_ok(second, &output, args, true);
        let reused = Image::read(&t.path(&output));
        let cold = link(t, second, args);
        let [reused, cold] = [&reused, &cold].map(|image| image.contents(image.expect(section)).to_vec());
        assert_eq!(reused, cold, "{what} {} then {}", first.display(), second.display());
    }
}

#[test]
fn aarch64_tlsdesc_personality_toggles_match_cold_output() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let source = format!(
        ".text\n.globl fn\nfn: adrp x0,:tlsdesc:tv+8\nldr x1,[x0,:tlsdesc_lo12:tv+8]\nadd x0,x0,:tlsdesc_lo12:tv+8\n.tlsdesccall tv\nblr x1\nret\n{TLS}"
    );
    let obj = t.obj_for("tlsdesc", "aarch64-linux-gnu", &[], &source);
    personality_toggles(&t, &["-shared", &obj], ".text", "aarch64");
}

/// Every architecture whose applier reads frontend policy; even an equal
/// result needs a key bound to that policy.
#[test]
fn data_relocation_personality_toggles_rebuild_and_match_cold_output() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    for (target, word, prefix) in [
        ("aarch64-linux-gnu", ".quad", ""),
        ("arm-linux-gnueabihf", ".word", ""),
        ("riscv64-linux-gnu", ".quad", ""),
        ("loongarch64-linux-gnu", ".quad", ""),
        ("powerpc64le-linux-gnu", ".quad", ".abiversion 2\n"),
        ("s390x-linux-gnu", ".quad", ""),
        ("sparcv9-linux-gnu", ".xword", ""),
    ] {
        let source = format!("{prefix}.data\n.globl ptr\nptr: {word} target\n.globl target\ntarget: {word} 1\n");
        let obj = t.obj_for("policy", target, &[], &source);
        personality_toggles(&t, &[&obj], ".data", target);
    }
}
