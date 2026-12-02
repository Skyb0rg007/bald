//! i386 `-z nocopyreloc`: absolute and PC-relative text references to a
//! library's variable take symbolic text relocations instead of a COPY,
//! calls a PLT slot, and `-z text` then refuses the link, as in GNU ld 2.44.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;

#[test]
fn i386_nocopyreloc_text_references_become_text_relocations() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    let target = "i386-linux-gnu";
    let shared = t.obj_for(
        "shared",
        target,
        &[],
        ".text\n.globl fun\n.type fun,@function\nfun: ret\n.data\n.globl datum\n.type datum,@object\n\
         .size datum,4\ndatum: .long 123\n",
    );
    t.tool(gnu_ld(), &["-m", "elf_i386", "-shared", "-o", "lib.so", &shared]);
    let object = t.obj_for(
        "read",
        target,
        &[],
        ".text\n.globl _start\n_start: movl datum,%eax\nret\n.long datum-.\n.long fun\n",
    );
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        let args = ["-m", "elf_i386", &object, "./lib.so", "-z", "nocopyreloc"];
        t.link_ok(&linker, &args);
        let relocations = t.readelf("-rW");
        assert!(!relocations.contains("COPY"), "{linker:?}: {relocations}");
        for kind in ["R_386_32", "R_386_PC32", "JUMP_SLOT"] {
            assert!(relocations.contains(kind), "{linker:?} {kind}: {relocations}");
        }
        assert!(t.readelf("-dW").contains("TEXTREL"), "{linker:?}");
        assert!(!t.link(&linker, &[&args[..], &["-z", "text"]].concat()).status.success(), "{linker:?}");
    }
}
