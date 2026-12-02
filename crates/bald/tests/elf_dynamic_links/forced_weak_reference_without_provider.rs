//! `-u` makes an object's weak reference strong without being a reference
//! of its own: an `--as-needed` library that alone defines the name is not
//! needed, and GNU ld reports the object's now strong reference instead of
//! leaving an import no library provides.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;

#[test]
fn a_forced_weak_reference_to_a_dropped_library_is_undefined() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld");
        return;
    }
    let t = AsmLinks::new();
    t.dso(&gnu_ld(), "libqux", ".text\n.globl qux\n.type qux,@function\nqux: ret\n");
    let weak = t.obj("weak", ".weak qux\n.text\n.globl g\ng: call qux@PLT\nret\n");
    let none = t.obj("none", ".text\n.globl h\nh: ret\n");
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        let link = |object: &str| {
            t.link(&linker, &["-shared", "-z", "defs", object, "-u", "qux", "--as-needed", "./libqux.so"])
        };
        let out = link(&weak);
        assert!(!out.status.success(), "{linker:?} linked a strong reference no library provides");
        assert!(String::from_utf8_lossy(&out.stderr).contains("undefined reference to `qux'"), "{linker:?}: {out:?}");
        // `-u` alone refers to nothing a relocation uses.
        let out = link(&none);
        assert!(out.status.success(), "{linker:?}: {out:?}");
        assert!(!t.readelf("-dW").contains("libqux.so"), "{linker:?}");
    }
}
