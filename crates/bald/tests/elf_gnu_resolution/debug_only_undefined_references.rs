//! An undefined symbol referenced only from `.debug_info`: GNU ld 2.44
//! refuses the link unless `-S` strips debugging sections, and LLD 23
//! accepts it; each bald personality follows its reference.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn debug_only_undefined_reference_follows_each_personality() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj("debug", ".section .debug_info,\"\",@progbits\n.quad missing\n");
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        t.link_fails(&linker, &["entry.o", &object], "missing");
        t.link_ok(&linker, &["entry.o", &object, "-S"]);
    }
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &["entry.o", &object]);
    }
}
