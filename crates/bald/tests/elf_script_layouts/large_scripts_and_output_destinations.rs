#![cfg(target_os = "linux")]
//! Linker scripts past 1 MiB, and the file a script's `OUTPUT` names under
//! `-T`, positional, nested and included scripts, against GNU ld 2.44 and
//! LLD, with retained links matching fresh ones across edits.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LAYOUT: &[u8] = b"SECTIONS { . = 0x400000; .text : { *(.text) } }\n";

fn fixture() -> Option<AsmLinks> {
    let links = AsmLinks::ready(&["clang"], true)?;
    links.obj("entry", ".text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n");
    Some(links)
}

fn run(program: &Path, args: &[&str], dir: &Path, cache: &OsStr) -> Output {
    Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap()
}

fn ok(output: Output) -> Output {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

fn exit(path: &Path) -> Option<i32> {
    Command::new(path).output().unwrap().status.code()
}

fn file(dir: &Path, name: &[u8]) -> PathBuf {
    dir.join(OsStr::from_bytes(name))
}

/// bald (as `ld.lld` through `-flavor gnu` when `lld`) with `-T script` or
/// the positional script.
fn candidate(links: &AsmLinks, lld: bool, explicit: bool) -> (PathBuf, Vec<&'static str>) {
    let mut flags = if lld { vec!["-flavor", "gnu"] } else { vec![] };
    flags.extend(["--no-fork", "--threads=1"]);
    flags.extend(if explicit { &["-T", "case.ld"][..] } else { &["case.ld"][..] });
    (links.bald("ld.bfd"), flags)
}

#[test]
fn scripts_past_one_mebibyte_link_and_invalidate_retained_state() {
    let Some(links) = fixture() else { return };
    links.obj("generated_command_list_empty_object", ".section .note.GNU-stack,\"\",@progbits\n");
    let dir = links.path("");
    let script = links.path("case.ld");
    let large_cache = links.path("large-cache");
    for (lld, explicit) in [(false, false), (false, true), (true, false), (true, true)] {
        let (bald, flags) = candidate(&links, lld, explicit);
        let link = |cache: &OsStr| ok(run(&bald, &[&flags[..], &["-o", "large"]].concat(), &dir, cache));
        for size in [1_048_575, 1_048_576, 1_048_577, 2_097_152] {
            let prefix = [b"INPUT(entry.o)\n".as_slice(), LAYOUT, b"/*"].concat();
            let padding = vec![b'x'; size - prefix.len() - 2];
            std::fs::write(&script, [&prefix[..], &padding, b"*/"].concat()).unwrap();
            link("0".as_ref());
            assert_eq!(exit(&links.path("large")), Some(7), "{lld} {explicit} {size}");
        }
        let generated = [
            b"INPUT(generated_command_list_empty_object.o)\n".repeat(24000),
            b"INPUT(entry.o)\n".to_vec(),
            LAYOUT.to_vec(),
        ]
        .concat();
        assert!(generated.len() > 1_048_576);
        std::fs::write(&script, generated).unwrap();
        link("0".as_ref());
        assert_eq!(exit(&links.path("large")), Some(7));
        // A script edit above the former boundary must invalidate retained state.
        for value in [7, 8, 7] {
            let text = [LAYOUT, format!("state = {value}; /*").as_bytes(), &vec![b'x'; 1_048_576], b"*/"].concat();
            std::fs::write(&script, [b"INPUT(entry.o)\n".as_slice(), &text].concat()).unwrap();
            link(large_cache.as_os_str());
            let retained = std::fs::read(links.path("large")).unwrap();
            link("0".as_ref());
            assert_eq!(std::fs::read(links.path("large")).unwrap(), retained, "{lld} {explicit} {value}");
        }
    }
}

/// GNU ignores a positional script's `OUTPUT`, writing `a.out`; `-T` and
/// LLD honour it, and `-o` overrides both.
#[test]
fn script_output_names_select_one_byte_exact_destination() {
    let Some(links) = fixture() else { return };
    let dir = links.path("");
    let cache = links.path("cache");
    let names: [&[u8]; 6] =
        [b"plain", "caf\u{e9}".as_bytes(), b"raw\xff", b"raw\xc3", "raw\u{fffd}".as_bytes(), b"plain"];
    let choices = [&names[..5], &[b"a.out".as_slice(), b"override"]].concat();
    for (lld, explicit) in [(false, false), (false, true), (true, false), (true, true)] {
        let (bald, flags) = candidate(&links, lld, explicit);
        for overridden in [false, true] {
            let args = [&flags[..], if overridden { &["-o", "override"][..] } else { &[] }].concat();
            // One script, output and cache path across edits and restoration.
            for name in names {
                let script = [b"OUTPUT(\"".as_slice(), name, b"\")\nINPUT(entry.o)\n", LAYOUT].concat();
                std::fs::write(links.path("case.ld"), script).unwrap();
                let expected: &[u8] = if overridden {
                    b"override"
                } else if explicit || lld {
                    name
                } else {
                    b"a.out"
                };
                for choice in &choices {
                    std::fs::write(file(&dir, choice), "preserve").unwrap();
                }
                ok(run(&bald, &args, &dir, cache.as_os_str()));
                let out = file(&dir, expected);
                let retained = std::fs::read(&out).unwrap();
                assert_eq!(exit(&out), Some(7));
                for choice in choices.iter().filter(|choice| **choice != expected) {
                    assert_eq!(std::fs::read(file(&dir, choice)).unwrap(), b"preserve", "{lld} {explicit} {name:?}");
                }
                ok(run(&bald, &args, &dir, "0".as_ref()));
                assert_eq!(std::fs::read(&out).unwrap(), retained, "{lld} {explicit} {name:?}");
            }
        }
    }
}

/// The scripts of `kind`, with the outer `OUTPUT` naming `first` and the
/// nested one `second`, and the script arguments that load them.
fn nested_scripts(
    kind: &str,
    explicit: bool,
    first: &[u8],
    second: &[u8],
) -> (BTreeMap<&'static str, Vec<u8>>, Vec<&'static str>) {
    let outer = [b"OUTPUT(\"".as_slice(), first, b"\")\n"].concat();
    let inner = [b"OUTPUT(\"".as_slice(), second, b"\")\n"].concat();
    let placed = [&inner[..], b"INPUT(entry.o)\n", LAYOUT].concat();
    let either = |yes: &'static [&'static str], no: &'static [&'static str]| if explicit { yes } else { no };
    let (scripts, route): (Vec<(&str, Vec<u8>)>, Vec<&str>) = match kind {
        "preceding" => (
            vec![("first.ld", b"INPUT(inner.ld)\n".to_vec()), ("inner.ld", placed), ("later.ld", outer)],
            [either(&["-T", "first.ld"], &["first.ld"]), &["-T", "later.ld"]].concat(),
        ),
        "multiple" => (
            vec![("first.ld", outer), ("inner.ld", placed)],
            either(&["-T", "first.ld", "-T", "inner.ld"], &["first.ld", "inner.ld"]).to_vec(),
        ),
        _ => {
            let command: &[u8] = if kind.starts_with("input") { b"INPUT(inner.ld)\n" } else { b"INCLUDE inner.ld\n" };
            let body =
                if kind.ends_with("before") { [command, &outer].concat() } else { [&outer[..], command].concat() };
            (
                vec![
                    ("first.ld", [&body[..], LAYOUT].concat()),
                    ("inner.ld", [&inner[..], b"INPUT(entry.o)\n"].concat()),
                ],
                either(&["-T", "first.ld"], &["first.ld"]).to_vec(),
            )
        }
    };
    (scripts.into_iter().collect(), route)
}

/// The destination is compared with the reference independently of the
/// linker's ELF layout; every route reuses one script, output and cache path
/// across a byte-name edit, a failed edit and restoration.
#[test]
fn nested_script_outputs_match_reference_destinations_and_failure_cleanup() {
    let Some(links) = fixture() else { return };
    let root = links.path("");
    let reference_root = links.path("reference");
    std::fs::create_dir(&reference_root).unwrap();
    std::fs::copy(links.path("entry.o"), reference_root.join("entry.o")).unwrap();
    let names: [&[u8]; 6] =
        [b"first\xff", b"second\xc3", "first\u{fffd}".as_bytes(), "second\u{fffd}".as_bytes(), b"a.out", b"override"];
    for lld in [false, true] {
        let reference = if lld { reference_lld_path(Flavor::LdLld) } else { gnu_ld() };
        let bald = links.bald("ld.bfd");
        let mut flags = if lld { vec!["-flavor", "gnu"] } else { vec![] };
        flags.extend(["--no-fork", "--threads=1", "--incremental"]);
        for explicit in [false, true] {
            for kind in ["multiple", "preceding", "input-before", "input-after", "include-before", "include-after"] {
                for overridden in [false, true] {
                    if kind == "preceding" && !lld {
                        continue; // GNU rejects this nested INPUT script grammar.
                    }
                    let cache = links.path(&format!("cache-{lld}-{explicit}-{kind}-{overridden}"));
                    for reverse in [false, true, false] {
                        let (first, second) = if reverse { (names[1], names[0]) } else { (names[0], names[1]) };
                        let (scripts, route) = nested_scripts(kind, explicit, first, second);
                        let extra: &[&str] = if overridden { &["-o", "override"] } else { &[] };
                        let args = [&route[..], extra].concat();
                        let candidate_args = [&flags[..], &args].concat();
                        for directory in [&root, &reference_root] {
                            for (script, contents) in &scripts {
                                std::fs::write(directory.join(script), contents).unwrap();
                            }
                            for name in names {
                                std::fs::write(file(directory, name), "preserve").unwrap();
                            }
                        }
                        let label = format!("{lld} {explicit} {kind} {overridden} {reverse}");
                        ok(run(&reference, &args, &reference_root, "0".as_ref()));
                        let changed: Vec<&[u8]> = names
                            .into_iter()
                            .filter(|name| std::fs::read(file(&reference_root, name)).unwrap() != b"preserve")
                            .collect();
                        assert_eq!(changed.len(), 1, "{label}: {changed:?}");
                        let expected = changed[0];
                        assert_eq!(exit(&file(&reference_root, expected)), Some(7));
                        ok(run(&bald, &candidate_args, &root, cache.as_os_str()));
                        let out = file(&root, expected);
                        let retained = std::fs::read(&out).unwrap();
                        assert_ne!(retained, b"preserve", "{label}: wrong output destination {expected:?}");
                        assert_eq!(exit(&out), Some(7), "{label}");
                        for name in names.into_iter().filter(|name| *name != expected) {
                            assert_eq!(
                                std::fs::read(file(&root, name)).unwrap(),
                                b"preserve",
                                "{label}: overwrote {name:?}"
                            );
                        }
                        ok(run(&bald, &candidate_args, &root, "0".as_ref()));
                        assert_eq!(std::fs::read(&out).unwrap(), retained, "{label}: retained/fresh mismatch");
                        // Compare failed-output cleanup with the reference for
                        // every destination, including cached executables.
                        let before: Vec<Vec<u8>> =
                            names.iter().map(|name| std::fs::read(file(&root, name)).unwrap()).collect();
                        let bad = [&scripts["inner.ld"][..], b"INPUT(\n"].concat();
                        for directory in [&root, &reference_root] {
                            std::fs::write(directory.join("inner.ld"), &bad).unwrap();
                        }
                        assert!(!run(&reference, &args, &reference_root, "0".as_ref()).status.success(), "{label}");
                        let failed = run(&bald, &candidate_args, &root, cache.as_os_str());
                        assert!(!failed.status.success(), "{label}: bald accepted a malformed script");
                        assert!(failed.stderr.len() < 4096, "{label}: unbounded diagnostic");
                        for (name, contents) in names.iter().zip(&before) {
                            // GNU may remove an output on failure; parser stages
                            // differ, so compare bytes for every surviving path.
                            let path = file(&root, name);
                            if path.exists() || lld {
                                assert_eq!(
                                    &std::fs::read(&path).unwrap(),
                                    contents,
                                    "{label}: failed edit overwrote {name:?}"
                                );
                            }
                        }
                        std::fs::write(root.join("inner.ld"), &scripts["inner.ld"]).unwrap();
                        ok(run(&bald, &candidate_args, &root, cache.as_os_str()));
                        assert_eq!(std::fs::read(&out).unwrap(), retained, "{label}: restoration mismatch");
                    }
                }
            }
        }
    }
}
