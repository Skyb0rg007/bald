//! MinGW ld.lld mode refuses `SAME_SIZE` COMDATs of different sizes, as
//! LLD 23 does, naming the symbol.

use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn mismatched_same_size_comdats_are_refused() {
    if !tools_available(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let objects = [("small", 4), ("large", 8)].map(|(name, size)| {
        t.obj_for(
            name,
            "x86_64-windows-gnu",
            &[],
            &format!(".section .rdata$part,\"dr\",same_size,part\n.globl part\npart: .zero {size}\n"),
        )
    });
    for linker in [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")] {
        t.link_fails(&linker, &["-m", "i386pep", "-shared", &objects[0], &objects[1]], "part");
    }
}
