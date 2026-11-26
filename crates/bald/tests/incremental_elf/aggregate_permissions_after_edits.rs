use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

#[test]
fn retained_links_drop_permissions_an_edited_contributor_no_longer_asks_for() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    let t = AsmLinks::new();
    let read = t.obj("read", ".section .aggregate,\"a\",@progbits\n.quad 7\n");
    for personality in ["bald", "ld.lld"] {
        let output = format!("{personality}-flags");
        for (flags, wanted) in [("awx", 7), ("aw", 3), ("a", 2), ("ax", 6), ("a", 2)] {
            let edit = t.obj("edit", &format!(".section .aggregate,\"{flags}\",@progbits\n.quad 9\n"));
            t.retained_ok(&t.bald(personality), &output, &["-e", "0", &read, &edit]);
            let aggregate = Image::read(&t.path(&output)).expect(".aggregate").flags;
            assert_eq!(aggregate & 7, wanted, "{personality} {flags}");
        }
    }
}
