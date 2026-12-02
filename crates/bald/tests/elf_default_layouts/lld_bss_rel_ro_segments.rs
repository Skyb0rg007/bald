//! LLD 23 keeps `.bss.rel.ro` inputs as a NOBITS `.bss.rel.ro` output
//! inside `PT_GNU_RELRO`, in executables and shared libraries and past the
//! parallel binning threshold; GNU mode has no such output section.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_NOBITS};
use bald_test_support_lld::{Flavor, reference_lld_path};

const PT_GNU_RELRO: u32 = 0x6474_e552;

/// The output has a NOBITS `.bss.rel.ro` lying inside `PT_GNU_RELRO`.
fn assert_relro_bss(t: &AsmLinks, what: &str) {
    let image = Image::read(&t.path("out"));
    let bss = image.sections.iter().find(|s| s.name == ".bss.rel.ro" && s.kind == SHT_NOBITS);
    let bss = bss.unwrap_or_else(|| panic!("{what}: no NOBITS .bss.rel.ro"));
    let relro = image.segments.iter().find(|segment| segment.kind == PT_GNU_RELRO);
    let relro = relro.unwrap_or_else(|| panic!("{what}: no PT_GNU_RELRO"));
    assert!(relro.vaddr <= bss.addr && bss.addr + bss.size <= relro.vaddr + relro.memsz, "{what}: {relro:?} {bss:?}");
}

#[test]
fn lld_bss_rel_ro_stays_nobits_inside_relro() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj(
        "relro",
        ".text\n.globl _start\n_start: ret\n.section .bss.rel.ro,\"aw\",@nobits\n.zero 8\n\
         .section .bss.rel.ro.extra,\"aw\",@nobits\n.zero 8\n",
    );
    let shared = t.obj(
        "shared",
        ".section .bss.rel.ro,\"aw\",@nobits\n.globl ro\nro: .zero 16\n.data\n.quad 1\n.bss\n.zero 16\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &["-z", "relro", &object]);
        assert_relro_bss(&t, &format!("{linker:?}"));
        t.link_ok(&linker, &["-shared", &shared]);
        assert_relro_bss(&t, &format!("{linker:?} -shared"));
    }
    t.link_ok(&t.bald("ld.bfd"), &[&object]);
    assert!(!Image::read(&t.path("out")).sections.iter().any(|s| s.name.contains(".bss.rel.ro")));
    let pieces: String = (0..8192).map(|i| format!(".section .bss.rel.ro.p{i},\"aw\",@nobits\n.zero 8\n")).collect();
    let many = t.obj("many", &format!(".text\n.globl _start\n_start: ret\n{pieces}"));
    t.link_ok(&t.bald("ld.lld"), &["--threads=4", &many]);
    assert_relro_bss(&t, "--threads=4");
}
