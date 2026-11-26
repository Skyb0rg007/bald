//! `@SIZE` words naming a weak symbol only an `--as-needed` library that is
//! then dropped defines: no `R_X86_64_SIZE` record, no text relocation and
//! no needed entry; LLD 23 keeps the library's size, GNU ld 2.44 writes 0.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;

#[test]
fn dropped_as_needed_size_provider_leaves_no_dynamic_relocation() {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs an x86-64 Linux ELF host and GNU ld 2.44");
        return;
    }
    let t = AsmLinks::new();
    t.dso(&gnu_ld(), "libsize", ".data\n.globl sized\n.type sized,@object\n.size sized,16\nsized: .zero 16\n");
    t.dso(&gnu_ld(), "libkeep", ".data\n.globl unrelated\nunrelated: .quad 42\n");
    let object = t.obj(
        "size",
        ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\",@progbits\n.weak sized\n\
         .quad sized@SIZE\n.long sized@SIZE+4\n",
    );
    for linker in t.gnu_lld_and_bald() {
        let lld = linker.file_name().is_some_and(|name| name.to_string_lossy().starts_with("ld.lld"));
        for keep in [&[][..], &["--no-as-needed", "./libkeep.so"]] {
            t.link_ok(&linker, &[&[&object, "--as-needed", "./libsize.so"][..], keep].concat());
            let what = format!("{linker:?} {keep:?}");
            assert!(!t.readelf("-rW").contains("SIZE"), "{what}");
            let dynamic = t.readelf("-dW");
            assert!(!dynamic.contains("libsize.so") && !dynamic.contains("TEXTREL"), "{what}: {dynamic}");
            assert_eq!(dynamic.contains("libkeep.so"), !keep.is_empty(), "{what}: {dynamic}");
            let image = Image::read(&t.path("out"));
            let size: u64 = if lld { 16 } else { 0 };
            let expected = [&size.to_le_bytes()[..], &(size as u32 + 4).to_le_bytes()].concat();
            assert_eq!(image.contents(image.expect(".rodata")), expected, "{what}");
        }
    }
}
