//! A script that puts a non-TLS output section between two TLS ones.

use bald_test_support_host_tools::asm_links::AsmLinks;

/// LLD permits separated TLS outputs; GNU rejects the template, before
/// publishing an output.
#[test]
fn separated_tls_outputs_fail_before_publishing_only_as_gnu() {
    let Some(t) = AsmLinks::ready(&["as"], false) else { return };
    t.write(
        "split.s",
        ".section .t1,\"awT\",@progbits\n.long 42\n.section .gap,\"aw\",@progbits\n.long 99\n\
         .section .t2,\"awT\",@progbits\n.long 43\n",
    );
    t.tool("as", &["--64", "split.s", "-o", "split.o"]);
    t.write("split.ld", "SECTIONS { . = 0x400000; .t1 : { *(.t1) } .gap : { *(.gap) } .t2 : { *(.t2) } }");
    for (personality, links) in [("ld.bfd", false), ("ld.lld", true)] {
        std::fs::write(t.path("split"), b"previous").unwrap();
        let result = t.link_to(&t.bald(personality), "split", &["-T", "split.ld", "split.o"], false);
        assert_eq!(result.status.success(), links, "{personality}: {}", String::from_utf8_lossy(&result.stderr));
        let after = std::fs::read(t.path("split")).ok();
        if links {
            assert_ne!(after.as_deref(), Some(&b"previous"[..]), "{personality}");
        } else {
            assert_eq!(after, None, "{personality}");
        }
    }
}
