#![cfg(target_os = "linux")]

use crate::harness::{BALD, LLD, W, execute, memory_limits, p, read, width};
use bald_test_support_wasm_objects::{blob, name, node_runs_wasm64, section, u, validates};
use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[test]
fn relocatable_memory_limits_match_wasm_ld_for_defined_and_imported_memory() {
    let Some(w) = W::new() else { return };
    for wide in [false, true] {
        let (emulation, target) = width(wide);
        let obj = w.obj("partial_data", "int data = 7;", target);
        let width_bit = if wide { 4 } else { 0 };
        for imported in [false, true] {
            let import: &[&str] = if imported { &["--import-memory"] } else { &[] };
            for (flags, expected) in [
                (&["--initial-memory=262144"][..], (0, 4, None, 16)),
                (&["--max-memory=327680"], (1, 1, Some(5), 16)),
                (&["--initial-heap=131072"], (0, 3, None, 16)),
                (&["--no-growable-memory"], (1, 1, Some(1), 16)),
                (&["--page-size=1", "--max-memory=8"], (9, 4, Some(8), 0)),
            ] {
                for linker in [BALD, LLD] {
                    let out = w.partial(&[&obj], &[emulation, import, flags].concat(), linker);
                    assert_eq!(
                        memory_limits(&out, imported),
                        (expected.0 | width_bit, expected.1, expected.2, expected.3),
                        "{linker:?} {wide} {imported} {flags:?}"
                    );
                }
            }
        }
    }
    let obj = w.obj("bad_limits", "int data = 7;", &[]);
    let out = w.path("existing.o");
    for (flags, diagnostic) in [
        (&["--initial-memory=123"][..], "initial memory must be aligned"),
        (&["--max-memory=123"], "maximum memory must be aligned"),
        (&["--initial-heap=123"], "initial heap must be aligned"),
        (&["--initial-memory=262144", "--max-memory=196608"], "maximum memory too small"),
    ] {
        std::fs::write(&out, b"previous").unwrap();
        let result = w.fail(BALD, &[&["-r", p(&obj), "-o", p(&out)][..], flags].concat());
        assert!(result.stderr.contains(diagnostic), "{}", result.stderr);
        assert_eq!(read(&out), b"previous");
    }
}

#[test]
fn custom_memory_page_size() {
    let Some(w) = W::new() else { return };
    let lld_pages = w.run_ok(LLD, &["--help"]).stdout.contains("--page-size");
    for wide in [false, true] {
        let (link64, target64) = width(wide);
        let obj = w.obj("small_pages", "int result(void){return 42;}", target64);
        for linker in if lld_pages { vec![BALD, LLD] } else { vec![BALD] } {
            for imported in [false, true] {
                let import: &[&str] = if imported { &["--import-memory"] } else { &[] };
                let flags = [
                    &["--export=result", "--page-size=1", "--initial-memory=70001", "--max-memory=80003"][..],
                    link64,
                    import,
                ];
                let out = w.link(&[&obj], &flags.concat(), linker);
                let flags = 9 + if wide { 4 } else { 0 };
                assert_eq!(
                    memory_limits(&out, imported),
                    (flags, 70001, Some(80003), 0),
                    "{linker:?} {wide} {imported}"
                );
            }
        }
        if !wide {
            let out = w.link(
                &[&obj],
                &["--export=result", "--page-size=1", "--initial-memory=4294967295", "--max-memory=4294967295"],
                BALD,
            );
            assert_eq!(memory_limits(&out, false), (9, 4294967295, Some(4294967295), 0));
        }
    }
}

#[test]
fn memory_limits_reject_unencodable_and_implicit_maximum_overflows() {
    let Some(w) = W::new() else { return };
    let mut wide_obj = PathBuf::new();
    for (wide, variants) in [
        (
            false,
            &[
                &["--page-size=1", "--initial-memory=4294967296"][..],
                &["--page-size=1", "--max-memory=4294967296"],
                &["--page-size=1", "--initial-memory=4294967296", "--no-growable-memory"],
            ][..],
        ),
        // Only PIC shared memory has an implicit maximum below the initial
        // size; static shared memory keeps its initial size.
        (
            true,
            &[
                &["--experimental-pic", "-pie", "--shared-memory", "--initial-memory=17179934720"][..],
                &["--experimental-pic", "-pie", "--shared-memory", "--initial-heap=17179869184"],
            ],
        ),
    ] {
        let (link64, _) = width(wide);
        // Data makes a 16 GiB initial heap too large, as in wasm-ld.
        let compile64: &[&str] = if wide { &["--target=wasm64", "-fPIC"] } else { &[] };
        let obj = w.obj(
            &format!("memory_limits_{wide}"),
            "int value=42; int result(void){return value;}",
            &[&["-matomics", "-mbulk-memory"][..], compile64].concat(),
        );
        let out = w.path("invalid-memory.wasm");
        for flags in variants {
            for imported in [false, true] {
                std::fs::write(&out, b"preserved output").unwrap();
                let import: &[&str] = if imported { &["--import-memory"] } else { &[] };
                let args =
                    [&["--no-entry"][..], link64, &["--export=result", p(&obj)], flags, import, &["-o", p(&out)]]
                        .concat();
                let failed = w.fail(BALD, &args);
                assert!(failed.stderr.contains("memory") || failed.stderr.contains("heap"), "{}", failed.stderr);
                assert!(!failed.stderr.contains("panicked"), "{}", failed.stderr);
                assert_eq!(read(&out), b"preserved output");
            }
        }
        wide_obj = obj;
    }
    // The implicit wasm64 shared maximum itself remains valid. Validate
    // without instantiating, so this test allocates no 16 GiB memory.
    let out = w.link(
        &[&wide_obj],
        &[
            "-mwasm64",
            "--experimental-pic",
            "-pie",
            "--export=result",
            "--shared-memory",
            "--initial-memory=17179869184",
        ],
        BALD,
    );
    if node_runs_wasm64() {
        assert!(validates(std::path::Path::new(&out)));
    }
}

/// The first line of `stderr`, without the tool and severity prefix.
fn first_diagnostic(stderr: &str) -> String {
    let line = stderr.lines().next().unwrap_or_default();
    let Some((tool, rest)) = line.split_once(char::is_whitespace) else { return line.into() };
    if !tool.ends_with(':') || tool.len() < 2 {
        return line.into();
    }
    match rest.find(':') {
        Some(colon) if rest.starts_with("error") && rest[colon + 1..].starts_with(' ') => rest[colon + 2..].into(),
        _ => rest.into(),
    }
}

/// The memory options are validated as wasm-ld validates them, including
/// the initial heap's alignment, with its diagnostics.
#[test]
fn memory_layout_diagnostics_match_wasm_ld() {
    let Some(w) = W::new() else { return };
    let source = "int value = 5; int result(void) { return value; }";
    let obj = w.obj("memory_layout", source, &[]);
    let out = w.path("layout.wasm");
    let compare = |prefix: &[&str], obj: &str, flags: &[&str]| {
        let first = [BALD, LLD].map(|linker| {
            let args = [prefix, &["--no-entry", "--export=result"], flags, &[obj, "-o", p(&out)]].concat();
            first_diagnostic(&w.fail(linker, &args).stderr)
        });
        assert_eq!(first[0], first[1], "{flags:?}");
    };
    for flags in [
        &["--initial-heap=1000"][..],
        &["--initial-heap=4294967296"],
        &["--initial-heap=65536", "--max-memory=131072"],
        &["--initial-heap=4294967296", "--export=__heap_base"],
        &["--initial-memory=1000"],
        &["--initial-memory=65536"],
        &["--initial-memory=65536", "--export=__heap_base"],
        &["--initial-memory=8589934592"],
        &["--max-memory=1000"],
        &["--max-memory=65536"],
        &["--max-memory=8589934592"],
        &["--initial-memory=196608", "--max-memory=131072"],
        &["--global-base=2000", "--stack-first"],
        &["--global-base=2000"],
        &["-z", "stack-size=100"],
    ] {
        compare(&[], p(&obj), flags);
    }
    // wasm-ld limits memory64 options to 16 GiB.
    let wide = w.obj("memory_layout_64", source, &["--target=wasm64"]);
    for flags in [&["--initial-memory=17179934720"], &["--max-memory=17179934720"], &["--initial-heap=17179869184"]] {
        compare(&["-mwasm64"], p(&wide), flags);
    }
    let pic = w.obj("memory_layout_pic", source, &["-fPIC"]);
    for mode in ["--pie", "--shared"] {
        for linker in [BALD, LLD] {
            let result = w.run(linker, &[mode, "--no-entry", "--initial-heap=1000", p(&pic), "-o", p(&out)]);
            assert!(
                result.stderr.contains("initial heap must be aligned to the page size (65536 bytes)"),
                "{mode} {linker:?}: {}",
                result.stderr
            );
        }
    }
}

/// wasm-ld treats --global-base=0 as unset: data starts after the stack,
/// which comes first by default, or at 1024 with --no-stack-first.
#[test]
fn zero_global_base_is_the_default() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("zero_global_base", "int x = 5; int *address(void) { return &x; }", &[]);
    for (flags, expected) in [
        (&[][..], 65536),
        (&["--global-base=0"], 65536),
        (&["--global-base=0", "--no-stack-first"], 1024),
        (&["--global-base=0", "--stack-first"], 65536),
    ] {
        w.compare(&[&obj], &[&["--export=address"][..], flags].concat(), "e.address()", json!(expected));
    }
}

/// wasm-ld treats a zero initial or maximum memory as unset.
#[test]
fn zero_memory_sizes_are_unset() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("zero_memory", "int value = 5; int result(void) { return value; }", &[]);
    for linker in [BALD, LLD] {
        let out = w.link(&[&obj], &["--export=result", "--initial-memory=0", "--max-memory=0"], linker);
        assert_eq!(memory_limits(&out, false), (0, 2, None, 16), "{linker:?}");
    }
}

/// wasm-ld rejects a --max-memory beside --no-growable-memory instead of
/// picking one of the two.
#[test]
fn fixed_memory_rejects_a_maximum() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("fixed_memory", "int result(void) { return 42; }", &[]);
    let pic = w.obj("fixed_memory_pic", "int result(void) { return 42; }", &["-fPIC"]);
    for linker in [BALD, LLD] {
        let result = w.run(
            linker,
            &["--no-entry", "--no-growable-memory", "--max-memory=131072", p(&obj), "-o", p(&w.path("fixed.wasm"))],
        );
        assert!(result.stderr.contains("--max-memory is incompatible with --no-growable-memory"), "{linker:?}");
        let out = w.link(&[&obj], &["--no-growable-memory", "--initial-memory=131072"], linker);
        assert_eq!(memory_limits(&out, false), (1, 2, Some(2), 16), "{linker:?}");
        // A side module without data needs no pages; a zero maximum would
        // leave it no memory to instantiate with, so none is set.
        let out = w.link(&[&pic], &["--experimental-pic", "--shared", "--no-growable-memory"], linker);
        let (flags, minimum, _, _) = memory_limits(&out, true);
        assert_eq!((flags, minimum), (0, 0), "{linker:?}");
    }
}

/// The SHA-1 digest of `data`, by sha1sum.
fn sha1(data: &[u8]) -> Vec<u8> {
    let mut child = Command::new("sha1sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    let output = child.wait_with_output().unwrap();
    let hex = String::from_utf8(output.stdout).unwrap();
    (0..40).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect()
}

#[test]
fn build_ids() {
    let Some(w) = W::with(&["sha1sum"]) else { return };
    let obj = w.obj("build_id", "int result(void){return 42;}", &[]);
    let ids = "WebAssembly.Module.customSections(m,\"build_id\").map(b=>Array.from(new Uint8Array(b)))";
    for linker in [BALD, LLD] {
        for (style, size) in [("fast", 16), ("sha1", 20), ("uuid", 16), ("0x0102abcd", 4), ("none", 0)] {
            let flags = ["--export=result", "--strip-all", &format!("--build-id={style}")].map(String::from);
            let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
            let out = w.link(&[&obj], &flags, linker);
            let values = execute(&out, ids);
            if size == 0 {
                assert_eq!(values, json!([]), "{linker:?}");
                continue;
            }
            let bytes: Vec<u8> = values[0].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect();
            assert_eq!(usize::from(bytes[0]), size, "{linker:?} {style}");
            let identifier = bytes[1..].to_vec();
            assert_eq!(identifier.len(), size, "{linker:?} {style}");
            if style == "0x0102abcd" {
                assert_eq!(identifier, [1, 2, 0xab, 0xcd]);
            }
            if style == "fast" || style == "uuid" {
                assert_eq!(identifier[6] >> 4, if style == "fast" { 5 } else { 4 }, "{linker:?} {style}");
                assert_eq!(identifier[8] >> 6, 2, "{linker:?} {style}");
            }
            if style == "sha1" {
                let mut contents = read(&out);
                assert!(contents.ends_with(&identifier), "{linker:?}");
                let at = contents.len() - size;
                contents[at..].fill(b' ');
                let hashes: Vec<u8> = contents.chunks(1024 * 1024).flat_map(sha1).collect();
                assert_eq!(identifier, sha1(&hashes), "{linker:?}");
            }
            let again = w.link(&[&obj], &flags, linker);
            let second = execute(
                &again,
                "Array.from(new Uint8Array(WebAssembly.Module.customSections(m,\"build_id\")[0])).slice(1)",
            );
            let second: Vec<u8> = second.as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect();
            assert_eq!(identifier == second, style != "uuid", "{linker:?} {style}");
        }
    }
}

/// An object holding only a linking section and `target_features` with
/// `(prefix, feature)` entries.
fn object_with_features(w: &W, label: &str, entries: &[(&str, &str)]) -> PathBuf {
    let features: Vec<Vec<u8>> =
        entries.iter().map(|(prefix, feature)| [prefix.as_bytes(), &name(feature)].concat()).collect();
    let custom = [&name("target_features")[..], &u(features.len() as u32), &features.concat()].concat();
    let module =
        [&b"\0asm\x01\0\0\0"[..], &section(0, &[&name("linking")[..], b"\x02"].concat()), &section(0, &custom)]
            .concat();
    let path = w.path(&format!("{label}.o"));
    std::fs::write(&path, module).unwrap();
    path
}

#[test]
fn target_feature_policy() {
    let Some(w) = W::new() else { return };
    let used = object_with_features(&w, "used", &[("+", "simd128")]);
    let banned = object_with_features(&w, "banned", &[("-", "simd128")]);
    let required = object_with_features(&w, "required", &[("=", "simd128")]);
    let out = w.path("features.wasm");
    // An index would make llvm-ar validate this deliberately malformed
    // object before the linker sees it. --whole-archive needs no index.
    let archive = w.path("required.a");
    w.llvm_ar(&["rcS", p(&archive), p(&required)]);
    for linker in [BALD, LLD] {
        for (inputs, flags, success) in [
            (&[p(&used), p(&banned)][..], &[][..], false),
            (&[p(&used), p(&banned)], &["--no-check-features"], true),
            (&[p(&used)], &["--features="], false),
            (&[p(&used)], &["--features=simd128"], true),
            (&[p(&used)], &["--features=", "--extra-features=simd128"], true),
            (&[p(&used)], &["--features=", "--no-check-features"], true),
        ] {
            let result = w.run(linker, &[&["--no-entry"][..], flags, inputs, &["-o", p(&out)]].concat());
            assert_eq!(result.ok(), success, "{linker:?} {inputs:?} {flags:?}: {}", result.stderr);
        }
        // As in current wasm-ld, LLVM 18's required-feature prefix (=) is
        // not a policy, in final and partial links alike.
        for flags in [&[][..], &["--no-check-features"], &["-r"]] {
            let failed =
                w.fail(linker, &[&["--no-entry"][..], flags, &[p(&required), p(&used), "-o", p(&out)]].concat());
            assert!(failed.stderr.contains("unknown feature policy prefix"), "{linker:?} {flags:?}: {}", failed.stderr);
            // The error names the input once.
            assert_eq!(failed.stderr.matches("required.o").count(), 1, "{linker:?} {flags:?}: {}", failed.stderr);
        }
        let failed = w.fail(linker, &["--no-entry", "--whole-archive", p(&archive), p(&used), "-o", p(&out)]);
        assert_eq!(failed.stderr.matches("required.o").count(), 1, "{linker:?}: {}", failed.stderr);
    }
}

/// -mcpu=bleeding-edge marks +multimemory on objects with one memory;
/// wasm-ld links them, and keeps the marking in the output.
#[test]
fn multimemory_feature_marking() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("multimemory", "int result(void){return 42;}", &["-mmultimemory"]);
    for linker in [BALD, LLD] {
        let out = w.link(&[&obj], &["--export=result"], linker);
        assert_eq!(execute(&out, "e.result()"), json!(42), "{linker:?}");
        assert!(read(&out).windows(13).any(|window| window == b"+\x0bmultimemory"), "{linker:?}");
    }
    // A second memory is still refused.
    let memories: Vec<Vec<u8>> =
        ["m0", "m1"].iter().map(|field| [&blob(b"env")[..], &name(field), b"\x02\x00\x01"].concat()).collect();
    let two = w.path("two-memories.o");
    let module = [
        &b"\0asm\x01\0\0\0"[..],
        &section(2, &[&u(2)[..], &memories.concat()].concat()),
        &section(0, &[&name("linking")[..], b"\x02"].concat()),
    ]
    .concat();
    std::fs::write(&two, module).unwrap();
    let failed = w.fail(BALD, &["--no-entry", p(&two), "-o", p(&w.path("two.wasm"))]);
    assert!(failed.stderr.contains("multiple input memories are unsupported"), "{}", failed.stderr);
}

#[test]
fn keep_custom_section_when_stripping() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("custom", "int result(void){return 42;}", &[]);
    let payload = [&[8][..], b"buildtag", b"hello"].concat();
    let mut data = read(&obj);
    data.extend([0, payload.len() as u8]);
    data.extend(&payload);
    std::fs::write(&obj, data).unwrap();
    let expression = "[e.result(),WebAssembly.Module.customSections(m,\"buildtag\").map(b=>Buffer.from(b).toString())]";
    for linker in [BALD, LLD] {
        for partial in [false, true] {
            for keep in [false, true] {
                let flags: &[&str] = if keep { &["--strip-all", "--keep-section=buildtag"] } else { &["--strip-all"] };
                let input = if partial { w.partial(&[&obj], flags, linker) } else { obj.clone() };
                let out = w.link(&[&input], &[&["--export=result"][..], flags].concat(), linker);
                assert_eq!(execute(&out, expression), json!([42, ["hello"]]), "{linker:?} {partial} {keep}");
            }
        }
    }
}

#[test]
fn keep_synthesized_metadata_when_stripping() {
    let Some(w) = W::new() else { return };
    let obj = w.obj("metadata", "int result(void){return 42;}", &[]);
    for linker in [BALD, LLD] {
        for kept in ["name", "producers", "target_features"] {
            for partial in [false, true] {
                let keep = format!("--keep-section={kept}");
                let flags = ["--strip-all", keep.as_str()];
                let input = if partial { w.partial(&[&obj], &flags, linker) } else { obj.clone() };
                let out = w.link(&[&input], &[&["--export=result"][..], &flags].concat(), linker);
                let count =
                    execute(&out, &format!("WebAssembly.Module.customSections(m,{}).length", Value::from(kept)));
                assert_eq!(count, json!(1), "{linker:?} {kept} {partial}");
            }
        }
    }
}
