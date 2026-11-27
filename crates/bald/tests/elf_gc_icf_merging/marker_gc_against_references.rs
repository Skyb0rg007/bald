//! Marker GC follows reachability and explicit roots, independently of
//! reference counts: bald's warm and fresh links run like GNU ld 2.44's or
//! LLD's, with the same marker-bounded section contents.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn start(t: &AsmLinks, weak: bool, extra: &str, dead: &str) -> String {
    let weak = if weak { ".weak __start_registry,__stop_registry\n" } else { "" };
    t.obj(
        "start",
        &format!(
            ".text\n.globl _start\n{weak}_start:{extra}\nxor %edi,%edi\n\
             lea __start_registry(%rip),%rsi\nlea __stop_registry(%rip),%rdx\n\
             1: cmp %rdx,%rsi\nje 2f\nadd (%rsi),%edi\nadd $4,%rsi\njmp 1b\n2: mov $60,%eax\nsyscall\n{dead}"
        ),
    )
}

fn words(t: &AsmLinks, image: &str, name: &str) -> Vec<Vec<u8>> {
    let elf = Image::read(&t.path(image));
    let data = elf.sections.iter().find(|section| section.name == name).map_or(&[][..], |s| elf.contents(s));
    let mut words: Vec<Vec<u8>> = data.chunks(4).map(<[u8]>::to_vec).collect();
    words.sort();
    words
}

fn check(t: &AsmLinks, objects: &[&str], flags: &[&str], flavors: &[&str], sections: &[&str], whole_merge: bool) {
    let gnu = bald_test_support_host_tools::gnu_ld();
    let lld = reference_lld_path(Flavor::LdLld);
    for &flavor in flavors {
        let what = format!("{flavor} {flags:?} {objects:?}");
        // LLD follows the intended start-stop-gc reachability rule. GNU's
        // explicit marker-root extension still uses GNU as its control.
        let explicit_marker = flags.iter().any(|flag| flag.contains("__start_") || flag.contains("__stop_"));
        let lld_control = flavor == "ld.lld" || (flags.contains(&"start-stop-gc") && !explicit_marker);
        let args = [&["--gc-sections"], flags, objects].concat();
        let reference = t.link_to(if lld_control { &lld } else { &gnu }, "reference", &args, false);
        let mut control = "reference";
        let mut expected = reference.status.success().then(|| t.exit_code("reference"));
        if whole_merge && flavor == "ld.lld" && flags.contains(&"nostart-stop-gc") {
            // Intentional divergence: bald keeps a live merge section whole,
            // like GNU, in both personalities. LLD sweeps its unreferenced
            // pieces (clanker-docs/output-order-policy.md).
            assert_eq!(expected, Some(Some(0)), "{what}: LLD collects the unreferenced merge pieces");
            t.link_to_ok(&gnu, "whole-merge-reference", &args, false);
            control = "whole-merge-reference";
            expected = Some(t.exit_code(control));
            assert_ne!(expected, Some(Some(0)), "{what}: GNU keeps the live merge section whole");
        }
        let personality: &[&str] = if flavor == "bald" { &["--personality=gnu"] } else { &[] };
        let args = [personality, &["--gc-sections"], flags, objects].concat();
        t.incremental_pair(&t.bald(flavor), &args, expected.is_some());
        if let Some(expected) = expected {
            assert_eq!(t.exit_code("out"), expected, "{what}");
            let image = std::fs::read(t.path("out")).unwrap();
            let marker = b"MARKER_WHOLE_DEAD_MERGE_MUST_DIE";
            assert!(!image.windows(marker.len()).any(|window| window == marker), "{what}");
            for name in sections {
                // Merge order is independent of which entries GC retains.
                assert_eq!(words(t, "out", name), words(t, control, name), "{what} {name}");
            }
        }
    }
}

const POLICIES: [&[&str]; 3] = [&[], &["-z", "start-stop-gc"], &["-z", "nostart-stop-gc"]];
const BOTH: &[&str] = &["bald", "ld.lld"];

#[test]
fn first_and_repeated_live_references() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for (kind, entry, payload) in
        [("a", "", ".long 1,8"), ("aM", ",4", ".long 1,8"), ("aMS", ",1", ".asciz \"abc\"\n.asciz \"def\"")]
    {
        let items = t.obj(
            "items",
            &format!(
                ".section registry,\"{kind}\",@progbits{entry}\n{payload}\n\
                 .section .rodata.deadmerge,\"aMS\",@progbits,1\n.asciz \"MARKER_WHOLE_DEAD_MERGE_MUST_DIE\"\n"
            ),
        );
        for weak in [false, true] {
            for repeated in ["", "__start_registry", "__stop_registry"] {
                let extra = if repeated.is_empty() { String::new() } else { format!("lea {repeated}(%rip),%rax") };
                let start = start(&t, weak, &extra, "");
                for policy in POLICIES {
                    check(&t, &[&start, &items], policy, BOTH, &["registry"], kind != "a");
                }
            }
        }
    }
}

#[test]
fn separate_live_and_dead_referrers() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let first = t.obj("first", ".section registry,\"a\",@progbits\n.long 1\n");
    let second = t.obj("second", ".section registry,\"a\",@progbits\n.long 8\n");
    let helper = ".section .text.extra,\"ax\"\n.globl extra\nextra: lea __stop_registry(%rip),%rax; ret\n";
    for live in [false, true] {
        for weak in [false, true] {
            for separate_file in [false, true] {
                let start =
                    start(&t, weak, if live { "call extra" } else { "" }, if separate_file { "" } else { helper });
                let mut objects = vec![start.as_str()];
                let extra = t.obj("extra", helper);
                if separate_file {
                    objects.push(&extra);
                }
                objects.extend([first.as_str(), &second]);
                for policy in POLICIES {
                    check(&t, &objects, policy, BOTH, &["registry"], false);
                }
            }
        }
    }
}

/// Many `.quad` data references to the markers from live code, linked with
/// several threads, do not retain the sections under `start-stop-gc`.
#[test]
fn many_data_marker_references_on_several_threads() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let first = t.obj("first", ".section registry,\"a\",@progbits\n.long 1\n");
    let second = t.obj("second", ".section registry,\"a\",@progbits\n.long 8\n");
    let start = start(&t, true, "", &".quad __start_registry,__stop_registry\n".repeat(3));
    check(&t, &[&start, &first, &second], &["-z", "start-stop-gc", "--threads=4"], BOTH, &["registry"], false);
}

/// LLD does not implement GNU's explicit marker-root extension, so the
/// `-u __start_registry` row is bald's GNU personality only.
#[test]
fn independent_retained_and_explicit_roots() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let first = t.obj("first", ".section registry,\"a\",@progbits\n.long 1\n");
    for root in ["retain", "undefined", "reference"] {
        for same_file in [false, true] {
            let prefix = if same_file { ".section registry,\"a\",@progbits\n.long 1\n" } else { "" };
            let flags = if root == "retain" { "aR" } else { "a" };
            let kept = t.obj(
                "kept",
                &format!("{prefix}.section registry,\"{flags}\",@progbits,unique,1\n.globl member\nmember: .long 8\n"),
            );
            for weak in [false, true] {
                let start = start(&t, weak, if root == "reference" { "lea member(%rip),%rax" } else { "" }, "");
                let policy: &[&str] = if root == "undefined" {
                    &["-z", "start-stop-gc", "-u", "member"]
                } else {
                    &["-z", "start-stop-gc"]
                };
                let objects: Vec<&str> =
                    if same_file { vec![start.as_str(), &kept] } else { vec![start.as_str(), &first, &kept] };
                check(&t, &objects, policy, BOTH, &["registry"], false);
            }
        }
    }
    let start = start(&t, false, "", "");
    check(&t, &[&start, &first], &["-z", "start-stop-gc", "-u", "__start_registry"], &["bald"], &["registry"], false);
}

#[test]
fn cached_live_reference_count_changes() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let first = t.obj("first", ".section registry,\"a\",@progbits\n.long 1\n");
    let second = t.obj("second", ".section registry,\"a\",@progbits\n.long 8\n");
    for &flavor in BOTH {
        for (extra, dead) in [
            ("lea __stop_registry(%rip),%rax", ""),
            ("", ""),
            ("lea __stop_registry(%rip),%rax\nlea __stop_registry(%rip),%rax", ""),
            ("", ".section .text.dead,\"ax\"\nlea __stop_registry(%rip),%rax; ret\n"),
            ("lea __start_registry(%rip),%rax", ""),
        ] {
            let start = start(&t, false, extra, dead);
            check(&t, &[&start, &first, &second], &["-z", "start-stop-gc"], &[flavor], &["registry"], false);
        }
    }
}

/// alpha holds a layout-specific pointer, so only the second wave's beta
/// is compared.
#[test]
fn marker_owner_exposes_more_live_marker_references() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let other = t.obj("other", ".section beta,\"a\",@progbits\n.quad 7\n");
    for repeats in [1, 2] {
        let start = t.obj(
            "cascade",
            &format!(
                ".text\n.globl _start\n_start:mov $37,%edi;mov $60,%eax;syscall\n{}\
                 .section alpha,\"a\",@progbits\n.quad later\n\
                 .section .text.later,\"ax\"\nlater:lea __start_beta(%rip),%rax\nlea __start_beta(%rip),%rax\nret\n\
                 .section beta,\"a\",@progbits\n.quad 5\n",
                ".quad __start_alpha\n".repeat(repeats)
            ),
        );
        check(&t, &[&start, &other], &["-z", "start-stop-gc"], BOTH, &["beta"], false);
    }
}
