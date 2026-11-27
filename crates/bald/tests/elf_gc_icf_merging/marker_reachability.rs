//! Marker GC follows reachability, independently of relocation multiplicity.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

/// LLD does not implement GNU's explicit marker-root extension, so the
/// `-u __start_registry` row is bald's GNU personality only.
#[test]
fn duplicate_marker_references_do_not_retain_identifier_sections() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let first = t.obj("first", ".section registry,\"a\",@progbits\n.globl anchor\nanchor:.long 11\n");
    let second = t.obj("second", ".section registry,\"a\",@progbits\n.long 31\n");
    let rows: [(&str, &[&str], &[u32]); 4] = [
        ("start-stop-gc", &[], &[]),
        ("nostart-stop-gc", &[], &[11, 31]),
        ("start-stop-gc", &["-u", "anchor"], &[11]),
        ("start-stop-gc", &["-u", "__start_registry"], &[11, 31]),
    ];
    for extra in 0..4 {
        let start = t.obj(
            "start",
            &format!(
                ".text\n.globl _start\n.weak __start_registry,__stop_registry\n\
                 _start:lea __start_registry(%rip),%rax\nxor %edi,%edi\n\
                 test %rax,%rax\nsete %dil\nmov $60,%eax\nsyscall\n{}",
                ".quad __start_registry,__stop_registry\n".repeat(extra)
            ),
        );
        for flavor in ["bald", "ld.lld"] {
            for threads in ["--threads=1", "--threads=4"] {
                for (policy, root, expected) in rows {
                    if flavor == "ld.lld" && root == ["-u", "__start_registry"] {
                        continue;
                    }
                    let personality: &[&str] = if flavor == "bald" { &["--personality=gnu"] } else { &[] };
                    let flags: [&[&str]; 4] =
                        [&["--gc-sections", "-z", policy, threads], root, personality, &[&start, &first, &second]];
                    t.incremental_pair(&t.bald(flavor), &flags.concat(), true);
                    let what = format!("extra={extra} {flavor} {threads} {policy} {root:?}");
                    let image = Image::read(&t.path("out"));
                    let mut values: Vec<u32> = if image.has("registry") { image.words("registry") } else { Vec::new() };
                    values.sort();
                    assert_eq!(values, expected, "{what}");
                    let start_value = image.symbols().get("__start_registry").copied().unwrap_or(0);
                    assert_eq!(start_value == 0, expected.is_empty(), "{what}");
                    assert_eq!(t.exit_code("out"), Some(i32::from(expected.is_empty())), "{what}");
                }
            }
        }
    }
}

#[test]
fn unreachable_marker_cycles_do_not_create_roots() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    for count in 1..=3 {
        let object = t.obj(
            "cycle",
            &format!(
                ".text\n.globl _start\n.weak __start_alpha\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n{}\
                 .section alpha,\"a\",@progbits\n.quad later\n\
                 .section .text.later,\"ax\",@progbits\nlater:ret\n.quad __start_beta,__start_beta\n\
                 .section beta,\"a\",@progbits\n.quad missing_definition\n",
                ".quad __start_alpha\n".repeat(count)
            ),
        );
        let flags = ["--personality=gnu", "--gc-sections", "-z", "start-stop-gc", &object];
        t.incremental_pair(&t.bald("bald"), &flags, true);
        let image = Image::read(&t.path("out"));
        assert!(!image.has("alpha") && !image.has("beta"), "count={count}");
    }
}
