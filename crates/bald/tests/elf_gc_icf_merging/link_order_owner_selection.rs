//! `SHF_LINK_ORDER` metadata kept with its live owner through
//! `--gc-sections`, partial links and edits, by GNU ld 2.44, LLD and both
//! bald personalities.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;

#[test]
fn link_order_metadata_follows_the_live_owner_across_gc_partial_links_and_edits() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = AsmLinks::new();
    let names = ["a", "b", "dead"];
    let owners: String = names
        .iter()
        .map(|n| {
            format!(
                ".section .text.{n},\"ax\",@progbits\n.globl {n}\n{n}:mov $42,%eax\nret\n.section .meta.{n},\"ao\",@progbits,.text.{n}\n.quad {n}\n"
            )
        })
        .collect();
    let owners = t.obj("owners", &owners);
    for selected in ["a", "b", "a"] {
        let start = t.obj(
            "start",
            &format!(".text\n.globl _start\n_start:call {selected}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n"),
        );
        for (n, linker) in t.gnu_lld_and_bald().iter().enumerate() {
            t.link_to_ok(linker, "partial", &["-r", &owners], false);
            let output = format!("owners{n}");
            for inputs in [[start.as_str(), &owners], [start.as_str(), "partial"]] {
                t.checked(linker, &output, &["--gc-sections", inputs[0], inputs[1]]);
                let image = Image::read(&t.path(&output));
                let case = format!("{} {inputs:?} {selected}", linker.display());
                for name in names {
                    assert_eq!(image.has(&format!(".meta.{name}")), name == selected, "{case}");
                }
                let meta = image.expect(&format!(".meta.{selected}"));
                let owner = &image.sections[meta.link as usize];
                let pointer = u64::from_le_bytes(image.contents(meta).try_into().unwrap());
                assert_eq!(pointer, image.symbol(selected), "{case}");
                assert!((owner.addr..owner.addr + owner.size).contains(&pointer), "{case}");
                assert_eq!(t.exit_code(&output), Some(42), "{case}");
            }
        }
    }
}
