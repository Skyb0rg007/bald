//! Archive extraction around assignments, commons and DSO references,
//! compared with GNU ld 2.44.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use std::path::PathBuf;

const PROVIDER: &str = ".data\n.globl value, extracted\nvalue: .quad 99\nextracted: .quad 1\n";

fn setup() -> Option<(AsmLinks, [PathBuf; 2])> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    }
    let t = AsmLinks::new();
    let linkers = [gnu_ld(), t.bald("ld.bfd")];
    Some((t, linkers))
}

#[test]
fn assignments_before_an_archive_prevent_its_extraction() {
    let Some((t, linkers)) = setup() else { return };
    let main = t.obj("main", ".data\n.quad value\n");
    let archive = t.archive("provider", &[&t.obj("provider", PROVIDER)]);
    let script: &[&str] = &["-T", "script"];
    let kinds: [(&str, &[&str]); 6] = [
        ("defsym", &["--defsym=value=42"]),
        ("defsym_separate", &["--defsym", "value=42"]),
        ("assignment", script),
        ("provide", script),
        ("implicit_assignment", &["script"]),
        ("implicit_provide", &["script"]),
    ];
    for (kind, options) in kinds {
        let provide = kind.ends_with("provide");
        let implicit = kind.starts_with("implicit");
        let statement = if provide { "PROVIDE(value = 42);" } else { "value = 42;" };
        t.write("script", &format!("{statement} SECTIONS {{ .text : {{ *(.text) }} .data : {{ *(.data) }} }}"));
        for before in [true, false] {
            for linker in &linkers {
                let mut args = vec!["entry.o", &main];
                if before {
                    args.extend(options.iter().copied().chain([archive.as_str()]));
                } else {
                    args.extend([archive.as_str()].into_iter().chain(options.iter().copied()));
                }
                t.link_ok(linker, &args);
                let why = format!("{kind} before={before} {}", linker.display());
                assert_eq!(t.has_symbol("extracted"), !before || implicit, "{why}");
                if (before && !implicit) || !provide {
                    assert_eq!(t.symbol_value("value"), 42, "{why}");
                }
            }
        }
    }
}

#[test]
fn provide_leaves_an_earlier_common_eligible_for_archive_upgrade() {
    let Some((t, linkers)) = setup() else { return };
    let common = t.obj("common", ".comm value,4,4\n");
    let provider = t.obj("provider", ".data\n.globl value, extracted\nvalue: .long 42\nextracted: .long 1\n");
    let archive = t.archive("provider", &[&provider]);
    t.write(
        "script",
        "PROVIDE(value = 99); SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(COMMON) } }",
    );
    for before in [false, true] {
        for linker in &linkers {
            let inputs = if before { [common.as_str(), "-T", "script"] } else { ["-T", "script", &common] };
            t.link_ok(linker, &[&["entry.o"], &inputs[..], &[&archive]].concat());
            assert!(t.has_symbol("extracted"), "before={before} {}", linker.display());
        }
    }
}

#[test]
fn a_needed_dso_reference_keeps_a_later_as_needed_provider_over_an_earlier_archive() {
    let Some((t, linkers)) = setup() else { return };
    let archive = t.archive("early", &[&t.obj("early", PROVIDER)]);
    let user = t.dso(&gnu_ld(), "user", ".data\n.globl anchor\nanchor: .quad value\n");
    let provider = t.dso(&gnu_ld(), "provider", ".data\n.globl value\nvalue: .quad 42\n");
    let main = t.obj("main", ".data\n.quad anchor\n");
    for linker in &linkers {
        t.link_ok(linker, &["entry.o", &main, &archive, &user, "--as-needed", &provider]);
        assert!(t.needs("provider.so"), "{}", linker.display());
        assert!(!t.has_symbol("extracted"), "{}", linker.display());
    }
}

#[test]
fn a_weak_reference_turned_common_does_not_repeat_the_group() {
    let Some((t, linkers)) = setup() else { return };
    let weak = t.obj("weak", ".data\n.weak value\n.quad value\n");
    let common = t.obj("common", ".comm value,4,4\n");
    for wide in [false, true] {
        let padding: String = if wide {
            (0..16384).map(|i| format!(".globl unused{i}\n.set unused{i},1\n")).collect()
        } else {
            String::new()
        };
        let provider = t.obj(
            "provider",
            &format!(".data\n.globl value, extracted\nvalue: .long 42\nextracted: .long 1\n{padding}"),
        );
        let archive = t.archive(if wide { "provider-wide" } else { "provider-small" }, &[&provider]);
        for linker in &linkers {
            t.link_ok(linker, &["entry.o", &weak, "--start-group", &archive, &common, "--end-group"]);
            assert!(!t.has_symbol("extracted"), "wide={wide} {}", linker.display());
        }
    }
}

#[test]
fn a_common_upgrade_extracts_members_in_archive_map_order() {
    let Some((t, linkers)) = setup() else { return };
    let common = t.obj("common", ".data\n.quad other\n.comm value,4,4\n");
    let first = t.obj("first", ".data\n.globl value, first\nvalue: .long 11\nfirst: .long 1\n");
    let second = t.obj("second", ".data\n.globl value, other\nvalue: .long 22\nother: .long 2\n");
    let archive = t.archive("provider", &[&first, &second]);
    for linker in &linkers {
        t.link_fails(linker, &["entry.o", &common, &archive], "value");
        t.link_ok(linker, &["-z", "muldefs", "entry.o", &common, &archive]);
        assert!(t.has_symbol("first"), "{}", linker.display());
    }
}
