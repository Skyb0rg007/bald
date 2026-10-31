//! GNU PE archive scan order and script input provenance.
use bald_test_support_pe::pe::{P, bald, pe_section, run, tools};

#[test]
fn archive_provider_follows_reference_and_groups_rescan() {
    if !tools() {
        return;
    }
    for (target, emulation) in [
        ("x86_64-windows-gnu", "i386pep"),
        ("i686-windows-gnu", "i386pe"),
    ] {
        let t = P::new();
        let main = t.assemble("main", target, ".text\n.globl entry\nentry: jmp answer\n");
        let a = t.assemble(
            "a",
            target,
            ".text\n.globl answer\nanswer: ret\n.data\n.long 101\n",
        );
        let b = t.assemble(
            "b",
            target,
            ".text\n.globl answer\nanswer: ret\n.data\n.long 201\n",
        );
        t.llvm_ar("liba.a", &[&a]);
        t.llvm_ar("libb.a", &[&b]);
        for (group, expected) in [(0, 201u32), (1, 101u32), (2, 101u32)] {
            let exe = t.path("out.exe");
            let mut command = bald("entry", &exe);
            command.args(["-m", emulation]);
            if group == 1 {
                command.arg("--start-group");
            }
            if group == 2 {
                let script = t.path("group.ld");
                std::fs::write(
                    &script,
                    format!(
                        "GROUP ( {} {} )",
                        t.path("liba.a").display(),
                        main.display()
                    ),
                )
                .unwrap();
                command.arg(script);
            } else {
                command.arg(t.path("liba.a")).arg(&main);
            }
            if group == 1 {
                command.arg("--end-group");
            }
            command.arg(t.path("libb.a"));
            run(&mut command);
            assert_eq!(&pe_section(&exe, b".data").1[..4], &expected.to_le_bytes());
        }
    }
}

#[test]
fn whole_archive_members_match_script_file_patterns() {
    if !tools() {
        return;
    }
    let t = P::new();
    let main = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: ret\n",
    );
    let member = t.assemble(
        "member",
        "x86_64-windows-gnu",
        ".section .ta,\"dr\"\n.long 42\n",
    );
    t.llvm_ar("libmembers.a", &[&member]);
    let script = t.path("order.ld");
    std::fs::write(
        &script,
        "SECTIONS { .picked : { *libmembers.a:*(.ta) } } INSERT AFTER .text;\n",
    )
    .unwrap();
    let exe = t.path("out.exe");
    run(bald("entry", &exe)
        .arg(&main)
        .arg("--whole-archive")
        .arg(t.path("libmembers.a"))
        .arg("--no-whole-archive")
        .arg("-T")
        .arg(script));
    assert_eq!(&pe_section(&exe, b".picked").1[..4], &42u32.to_le_bytes());
}
