//! LLD 23 keeps `.bss.rel.ro` inputs as a NOBITS `.bss.rel.ro` output
//! inside `PT_GNU_RELRO`, also past the parallel binning threshold; GNU
//! mode has no such output section.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_NOBITS};
use bald_test_support_lld::{Flavor, reference_lld_path};

fn assert_relro_bss(t: &AsmLinks, what: &str) {
    let image = Image::read(&t.path("out"));
    assert!(image.sections.iter().any(|s| s.name == ".bss.rel.ro" && s.kind == SHT_NOBITS), "{what}");
    let segments = t.readelf("-lW");
    assert!(segments.contains("GNU_RELRO") && segments.contains(".bss.rel.ro"), "{what}: {segments}");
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
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &["-z", "relro", &object]);
        assert_relro_bss(&t, &format!("{linker:?}"));
    }
    t.link_ok(&t.bald("bald"), &[&object]);
    assert!(!Image::read(&t.path("out")).sections.iter().any(|s| s.name.contains(".bss.rel.ro")));
    let pieces: String = (0..8192).map(|i| format!(".section .bss.rel.ro.p{i},\"aw\",@nobits\n.zero 8\n")).collect();
    let many = t.obj("many", &format!(".text\n.globl _start\n_start: ret\n{pieces}"));
    t.link_ok(&t.bald("ld.lld"), &["--threads=4", &many]);
    let image = Image::read(&t.path("out"));
    assert!(image.sections.iter().any(|s| s.name == ".bss.rel.ro" && s.kind == SHT_NOBITS));
    assert!(t.readelf("-lW").contains("GNU_RELRO"));
}
