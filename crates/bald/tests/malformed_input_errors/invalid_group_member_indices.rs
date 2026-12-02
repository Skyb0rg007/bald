//! A section group naming the null section or one past the section table
//! fails a relocatable link without a panic or a published output.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_GROUP};

#[test]
fn group_members_outside_the_section_table_fail_without_publishing() {
    let Some(t) = AsmLinks::ready(&["as"], false) else { return };
    t.write("group.s", ".section .text.f,\"axG\",@progbits,sig\n.globl f\nf:ret\n");
    t.tool("as", &["--64", "group.s", "-o", "group.o"]);
    let image = Image::read(&t.path("group.o"));
    let group = image.sections.iter().find(|section| section.kind == SHT_GROUP).unwrap().offset as usize;
    let original = std::fs::read(t.path("group.o")).unwrap();
    for index in [0, image.sections.len() as u32, u32::MAX] {
        let mut bytes = original.clone();
        bytes[group + 4..group + 8].copy_from_slice(&index.to_le_bytes());
        std::fs::write(t.path("bad.o"), bytes).unwrap();
        for (personality, preserved) in [("ld.bfd", false), ("ld.lld", true)] {
            std::fs::write(t.path("bad-out"), b"previous").unwrap();
            let result = t.link_to(&t.bald(personality), "bad-out", &["-r", "bad.o"], false);
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(!result.status.success(), "{personality} member {index}");
            assert!(!stderr.contains("panicked"), "{personality} member {index}: {stderr}");
            let after = std::fs::read(t.path("bad-out")).ok();
            assert_eq!(after, preserved.then(|| b"previous".to_vec()), "{personality} member {index}");
        }
    }
}
