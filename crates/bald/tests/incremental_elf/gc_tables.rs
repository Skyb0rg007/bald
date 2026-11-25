//! Current GC membership and ICF candidates must survive cached edits.
use bald_test_support_incremental::{compile, fixture, fresh_equal, link};

#[test]
fn gc_group_and_link_order_members_grow_and_shrink() {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        "x86_64-linux-gnu",
        "held",
        ".section .text.uf,\"axG\",@progbits,uf,comdat\n.globl uf\nuf: .cfi_startproc\nret\n.cfi_endproc\n.section gset,\"aG\",@progbits,uf,comdat\n.quad 55\n.section meta,\"ao\",@progbits,.text.uf\n.quad 77\n",
        false,
    );
    let args = [
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "--gc-sections",
        "-z",
        "start-stop-gc",
        "--eh-frame-hdr",
        "-e",
        "entry",
        "entry.o",
        "held.o",
    ];
    for call in [false, true, false, true] {
        compile(
            dir,
            "x86_64-linux-gnu",
            "entry",
            &format!(
                ".text\n.globl entry\nentry: .cfi_startproc\n{}ret\n.cfi_endproc\n.data\n.quad __start_gset,__stop_gset,__start_meta,__stop_meta\n",
                if call { "call uf\n" } else { "" }
            ),
            false,
        );
        link(dir, &args, false);
        fresh_equal(dir, &args);
    }
}

#[test]
fn retained_symbol_filter_does_not_unpin_globals() {
    let temp = fixture();
    let dir = temp.path();
    std::fs::write(dir.join("keep"), "entry\n").unwrap();
    compile(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: .cfi_startproc\ncall f\nmov D(%rip),%eax\nret\n.cfi_endproc\n",
        false,
    );
    let args = [
        "--no-fork",
        "--threads=1",
        "--stats",
        "--incremental",
        "--eh-frame-hdr",
        "--retain-symbols-file=keep",
        "-e",
        "entry",
        "entry.o",
        "held.o",
    ];
    for count in [1, 40, 2] {
        compile(
            dir,
            "x86_64-linux-gnu",
            "held",
            &format!(
                ".text\n.globl f\nf: .cfi_startproc\n.rept {count}\nnop\n.endr\nret\n.cfi_endproc\n.data\n.globl D\nD: .long {count}\n"
            ),
            false,
        );
        link(dir, &args, false);
        fresh_equal(dir, &args);
    }
}
