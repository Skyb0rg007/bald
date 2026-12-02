#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! `SORT_*` input patterns, their nesting, file scopes and `--sort-section`
//! defaults lay out the same contribution bytes as GNU ld and LLD in each
//! personality, in retained, threaded, partial and debug-section links.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::{gnu_ld, have};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// `.out`'s bytes and its `prefix` symbols' offsets in it, with their type,
/// binding and `st_other`.
type Layout = (Vec<u8>, BTreeMap<String, (u64, u8, u8, u8)>);

fn layout(t: &AsmLinks, output: &str, prefix: &str) -> Layout {
    let image = Image::read(&t.path(output));
    let out = image.expect(".out");
    let others = image.symbol_others();
    let symbols = image
        .symbol_records(false)
        .into_iter()
        .filter(|(name, _)| name.starts_with(prefix))
        .map(|(name, s)| {
            let other = others[&name];
            (name, (s.value - out.addr, s.kind, s.bind, other))
        })
        .collect();
    (image.contents(out).to_vec(), symbols)
}

fn out_bytes(t: &AsmLinks, output: &str) -> Vec<u8> {
    let image = Image::read(&t.path(output));
    image.contents(image.expect(".out")).to_vec()
}

fn references() -> [PathBuf; 2] {
    [gnu_ld(), reference_lld_path(Flavor::LdLld)]
}

fn tools() -> bool {
    if !have(&["clang", "llvm-ar", "objcopy"]) {
        return false;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return false;
    }
    true
}

#[test]
fn sort_patterns_compose_like_the_reference_linkers_across_retained_edits() {
    if !tools() {
        return;
    }
    let t = AsmLinks::new();
    let mut objects = Vec::new();
    for (file, definitions) in
        [("a", [("z", 1, 0), ("a", 2, 3), ("m", 3, 2)]), ("b", [("z", 4, 2), ("a", 5, 0), ("m", 6, 3)])]
    {
        let source: String = definitions
            .iter()
            .map(|(name, value, align)| {
                format!(".section .item.{name},\"aw\",@progbits\n.p2align {align}\n.globl marker_{file}_{name}\nmarker_{file}_{name}:.byte {value}\n")
            })
            .collect();
        objects.push(t.obj(file, &source));
    }
    let patterns = [
        "*(SORT_BY_NAME(.item.*))",
        "*(SORT_BY_ALIGNMENT(.item.*))",
        "*(SORT_BY_NAME(SORT_BY_ALIGNMENT(.item.*)))",
        "*(SORT_BY_ALIGNMENT(SORT_BY_NAME(.item.*)))",
        "*(SORT_NONE(.item.z) SORT_BY_NAME(.item.*))",
        "*(SORT_BY_ALIGNMENT(.item.z) SORT_BY_NAME(.item.*))",
        "*(SORT_BY_NAME(EXCLUDE_FILE (*b.o) .item.*)) *(.item.*)",
        "*a.o(SORT_BY_NAME(.item.*)) *b.o(SORT_BY_ALIGNMENT(.item.*))",
    ];
    let candidates = [t.bald("ld.bfd"), t.bald("ld.lld")];
    for pattern in patterns.iter().chain(&patterns[..1]) {
        t.write("script.ld", &format!("SECTIONS {{ . = 0x400000; .out : {{ {pattern} }} }}"));
        for default in [&[][..], &["--sort-section=name"], &["--sort-section=alignment"]] {
            let args = [&["-T", "script.ld"][..], default, &[&objects[0], &objects[1]]].concat();
            // The reference frontends agree on the sorted contribution bytes.
            for (personality, (reference, candidate)) in references().iter().zip(&candidates).enumerate() {
                t.link_to_ok(reference, "reference", &args, false);
                let expected = layout(&t, "reference", "marker_");
                for threads in ["--threads=1", "--threads=4"] {
                    let warm = format!("warm-{personality}-{threads}-{}", default.first().unwrap_or(&"0"));
                    t.link_to_ok(candidate, &warm, &[&["--stats", "--incremental", threads][..], &args].concat(), true);
                    let actual = layout(&t, &warm, "marker_");
                    assert_eq!(actual, expected, "{pattern} {default:?} {}", candidate.display());
                    t.link_to_ok(candidate, "fresh", &args, false);
                    assert_eq!(out_bytes(&t, "fresh"), actual.0, "{pattern} {default:?}");
                }
            }
        }
    }
}

/// A large bucket through two partial-link stages. LLD's pattern partition
/// is transitive and uses a stable O(n log n) sort.
#[test]
fn large_sorted_bucket_survives_two_partial_links() {
    if !tools() {
        return;
    }
    let t = AsmLinks::new();
    let source: String = (0..3000).map(|i| format!(".section .item.{i:05},\"aw\",@progbits\n.long {i}\n")).collect();
    let object = t.obj("large", &source);
    t.write("large.ld", "SECTIONS { .out : { *(SORT_BY_NAME(.item.02*) SORT_BY_NAME(.item.*)) } }");
    for (reference, candidate) in references().iter().zip([t.bald("ld.bfd"), t.bald("ld.lld")]) {
        t.link_to_ok(reference, "large-ref", &["-T", "large.ld", &object], false);
        let expected = out_bytes(&t, "large-ref");
        for threads in ["--threads=1", "--threads=4"] {
            t.link_to_ok(&candidate, "large-partial.o", &[threads, "-r", "-T", "large.ld", &object], false);
            t.link_to_ok(&candidate, "large-final.o", &["-r", "large-partial.o"], false);
            assert_eq!(out_bytes(&t, "large-final.o"), expected, "{} {threads}", candidate.display());
        }
    }
}

/// Canonical debug names survive real legacy compression, archive
/// qualification and representation changes at stable paths.
#[test]
fn sorted_debug_sections_survive_compression_and_archive_qualification() {
    if !tools() {
        return;
    }
    let t = AsmLinks::new();
    std::fs::create_dir(t.path("canonical")).unwrap();
    for (file, values) in [("a", [("str", 65), ("line_str", 66)]), ("b", [("str", 67), ("line_str", 68)])] {
        let source: String = values
            .iter()
            .map(|(name, value)| {
                format!(".section .debug_{name},\"MS\",@progbits,1\n.globl debug_{file}_{name}\ndebug_{file}_{name}:.byte {value}\n.space 127\n")
            })
            .collect();
        let plain = t.obj(&format!("plain-{file}"), &source);
        let flags = "debug,readonly,contents";
        t.tool(
            "objcopy",
            &[
                "--set-section-flags",
                &format!(".debug_str={flags}"),
                "--set-section-flags",
                &format!(".debug_line_str={flags}"),
                &plain,
            ],
        );
        std::fs::copy(t.path(&plain), t.path(&format!("canonical/debug-{file}.o"))).unwrap();
    }
    t.tool("llvm-ar", &["rcs", "canonical/debug.a", "canonical/debug-a.o", "canonical/debug-b.o"]);
    let objects = ["debug-a.o", "debug-b.o"];
    let candidates = [t.bald("ld.bfd"), t.bald("ld.lld")];
    for compression in [None, Some("zlib"), Some("zlib-gnu"), None] {
        for (file, object) in ["a", "b"].iter().zip(objects) {
            let plain = format!("plain-{file}.o");
            match compression {
                Some(kind) => {
                    t.tool("objcopy", &[&format!("--compress-debug-sections={kind}"), &plain, object]);
                    let encoded = Image::read(&t.path(object));
                    if kind == "zlib-gnu" {
                        assert!(encoded.sections.iter().any(|s| s.name.starts_with(".zdebug")));
                    } else {
                        assert!(encoded.sections.iter().any(|s| s.name.starts_with(".debug_") && s.flags & 0x800 != 0));
                    }
                }
                None => drop(std::fs::copy(t.path(&plain), t.path(object)).unwrap()),
            }
        }
        let _ = std::fs::remove_file(t.path("debug.a"));
        t.tool("llvm-ar", &["rcs", "debug.a", objects[0], objects[1]]);
        for archived in [false, true] {
            let inputs = |dir: &str| -> Vec<String> {
                if archived {
                    vec!["--whole-archive".into(), format!("{dir}debug.a"), "--no-whole-archive".into()]
                } else {
                    objects.iter().map(|object| format!("{dir}{object}")).collect()
                }
            };
            let patterns = [
                "*(SORT_NONE(.debug_str) SORT_BY_NAME(.debug_*))",
                "*debug.a:debug-a.o(SORT_BY_NAME(.debug_*)) *(.debug_*)",
            ];
            for (selected, pattern) in patterns.iter().enumerate() {
                t.write("debug.ld", &format!("SECTIONS {{ .out : {{ {pattern} }} }}"));
                for (personality, (reference, candidate)) in references().iter().zip(&candidates).enumerate() {
                    let link = |linker: &PathBuf, output: &str, inputs: &[String], warm: bool| {
                        let mut args = vec!["-T", "debug.ld"];
                        if warm {
                            args.extend(["--stats", "--incremental"]);
                        }
                        args.extend(inputs.iter().map(String::as_str));
                        t.link_to_ok(linker, output, &args, warm);
                    };
                    link(reference, "debug-reference", &inputs(""), false);
                    let mut expected = "debug-reference";
                    let image = Image::read(&t.path(expected));
                    if compression == Some("zlib-gnu") && personality == 1 && !image.has(".out") {
                        // Pinned LLD leaves GNU legacy sections undecoded;
                        // bald sorts as LLD does with pre-decompressed inputs.
                        assert_eq!(&image.contents(image.expect(".zdebug_str"))[..4], b"ZLIB");
                        link(reference, "canonical-reference", &inputs("canonical/"), false);
                        expected = "canonical-reference";
                    }
                    let warm = format!("debug-warm-{archived}-{selected}-{personality}");
                    link(candidate, &warm, &inputs(""), true);
                    let what = (compression, archived, selected, personality);
                    let (reference_image, actual_image) = (Image::read(&t.path(expected)), Image::read(&t.path(&warm)));
                    assert!(reference_image.has(".out"), "{what:?}");
                    let (reference_out, actual_out) = (reference_image.expect(".out"), actual_image.expect(".out"));
                    assert_eq!(
                        (actual_out.kind, actual_out.flags),
                        (reference_out.kind, reference_out.flags),
                        "{what:?}"
                    );
                    let (expected_layout, actual_layout) =
                        (layout(&t, expected, "debug_"), layout(&t, &warm, "debug_"));
                    assert_eq!(actual_layout.0, expected_layout.0, "{what:?}");
                    let offsets = |layout: &Layout| -> BTreeMap<String, u64> {
                        layout.1.iter().map(|(name, symbol)| (name.clone(), symbol.0)).collect()
                    };
                    assert_eq!(offsets(&actual_layout), offsets(&expected_layout), "{what:?}");
                }
            }
        }
    }
}
