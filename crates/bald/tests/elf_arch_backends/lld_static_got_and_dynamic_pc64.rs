//! ld.lld-mode GOT and PC64 words compared with LLD 23: a LoongArch static
//! GOT moved above 4 GiB with its text, and s390x PC64 data words in a
//! shared library.

use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn loongarch_static_got_follows_text_above_4gib() {
    if !tools_available(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for(
        "moved",
        "loongarch64-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: la.got $a0, value\njr $ra\n.data\n.globl value\nvalue: .dword 7\n",
    );
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &[&object, "--section-start=.text=0x100000000"]);
        let image = Image::read(&t.path("out"));
        let got = image.expect(".got");
        assert!(got.addr > 0x100000000, "{linker:?}: {:#x}", got.addr);
        let slot = u64::from_le_bytes(image.contents(got)[..8].try_into().unwrap());
        assert_eq!(slot, image.symbol("value"), "{linker:?}");
    }
}

#[test]
fn s390x_pc64_words_take_dynamic_records_unless_bound_locally() {
    if !tools_available(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for(
        "pc64",
        "s390x-linux-gnu",
        &[],
        ".text\n.globl pointer\npointer: .quad target - .\n.data\n.globl target\ntarget: .quad 7\n",
    );
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_ok(&linker, &["-shared", "-z", "notext", &object]);
        let records = t.readelf("-rW");
        let named = records.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.iter().position(|f| *f == "R_390_PC64").and_then(|at| fields.get(at + 2)) == Some(&"target")
        });
        assert!(named, "{linker:?}: {records}");
        assert!(t.readelf("-dW").contains("TEXTREL"), "{linker:?}");
        let image = Image::read(&t.path("out"));
        assert_eq!(image.contents(image.expect(".text")), [0; 8], "{linker:?}");
        assert!(!t.link(&linker, &["-shared", "-z", "text", &object]).status.success(), "{linker:?}");
        t.link_ok(&linker, &["-shared", "-Bsymbolic", &object]);
        assert!(!t.readelf("-rW").contains("R_390_PC64"), "{linker:?}");
    }
}
