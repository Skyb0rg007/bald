//! Warm Wasm relinks across edit histories, each matching an uncached link.

use bald_test_support_wasm_objects::{I32_RESULT, Import, Linker, Object, Scratch, blob, execute, relocate, traps, u};
use std::path::PathBuf;
use std::process::Command;

const STRINGS: &str = "(()=>{const b=new Uint8Array(e.memory.buffer);return \
                       [e.a(),e.b(),e.c(),e.d(),e.e()].map(p=>{let s=\"\";\
                       while(b[p])s+=String.fromCharCode(b[p++]);return s})})()";

/// Duplicate owners, a suffix chain, an interior pointer and an empty string.
#[test]
fn pooled_string_owners_survive_edits_removals_and_archives() {
    let Some(t) = Scratch::new(&["clang", "llvm-ar"], true) else { return };
    let states = [
        ["prefixsuffix", "prefixsuffix", "suffix"],
        ["changedvalue", "prefixsuffix", "suffix"],
        ["changedvalue", "newestvalue!", "suffix"],
        ["prefixsuffix", "prefixsuffix", "suffix"],
        ["prefixsuffix", "prefixsuffix", ""],
        ["prefixsuffix", "prefixsuffix", "suffix"],
    ];
    for shared in [false, true] {
        for archive in [false, true] {
            let cc: &[&str] = if shared { &["-matomics", "-mbulk-memory"] } else { &[] };
            let mut flags =
                vec!["--incremental", "-O2", "--export=a", "--export=b", "--export=c", "--export=d", "--export=e"];
            if shared {
                flags.extend(["--shared-memory", "--max-memory=262144"]);
            }
            let label = format!("pool-{shared}-{archive}");
            for (step, strings) in states.iter().enumerate() {
                let context = format!("shared {shared}, archive {archive}, step {step}");
                let mut objects: Vec<_> = ["a", "b", "c"]
                    .iter()
                    .zip(strings)
                    .map(|(n, s)| t.compile(n, &format!("const char *{n}(void){{return \"{s}\";}}"), cc))
                    .collect();
                objects.push(t.compile("d", "const char *d(void){return \"prefixsuffix\"+6;}", cc));
                objects.push(t.compile("e", "const char *e(void){return \"\";}", cc));
                if archive {
                    objects = vec![t.archive("strings.a", &objects)];
                }
                let (out, log) = t.warm(&objects, &flags, &label);
                let expected = serde_json::json!([strings[0], strings[1], strings[2], "suffix", ""]);
                assert_eq!(execute(&out, STRINGS, "{}"), expected, "{context}: {log}");
                if step == 0 {
                    let pooled = "e.a()===e.b() && e.c()===e.a()+6 && e.d()===e.c()";
                    assert_eq!(execute(&out, pooled, "{}"), true, "{context}: pooling is not exercised");
                }
                let reference_flags: Vec<_> = flags.iter().copied().filter(|f| *f != "--incremental").collect();
                let reference = t.link_with(Linker::Lld, &objects, &reference_flags, "reference.wasm");
                assert_eq!(execute(&reference, STRINGS, "{}"), expected, "{context}: wasm-ld");
            }
            flags.retain(|f| *f != "--export=b");
            let objects: Vec<_> = ["a", "c", "d", "e"].iter().map(|n| t.path(&format!("{n}.o"))).collect();
            let (out, _) = t.warm(&objects, &flags, &label);
            let surviving = "e.c()===e.a()+6 && e.d()===e.c()";
            assert_eq!(execute(&out, surviving, "{}"), true, "shared {shared}, archive {archive}: owner removed");
        }
    }
}

/// Inserting an unrelated function before the target renumbers it while
/// `ref.func` keeps it live; code operands carry symbol relocations.
#[test]
fn function_references_follow_renumbering_edits_from_every_producer() {
    let Some(t) = Scratch::new(&[], false) else { return };
    for place in ["code", "global", "passive", "declarative"] {
        for imported in [false, true] {
            let flags: &[&str] = match place {
                "code" => &["--export=result"],
                "global" => &["--export=value"],
                _ => &[],
            };
            let expr = match place {
                "code" => "e.result()",
                "global" => "e.value.value()",
                _ => "42",
            };
            let imports: &[Import] = if imported { &[("host", 0, "env", "host", b"\0")] } else { &[] };
            for (step, index) in [0u8, 1, 0].into_iter().enumerate() {
                let context = format!("{place}, imported {imported}, step {step}");
                let mut functions: Vec<(&str, u32, Vec<u8>)> = Vec::new();
                if index != 0 {
                    functions.push(("padding", 0, b"\0\x41\x01\x0b".to_vec()));
                }
                if !imported {
                    functions.push(("host", 0, b"\0\x41\x2a\x0b".to_vec()));
                }
                let target = if imported { 0 } else { index };
                let elements: Vec<Vec<u8>> = match place {
                    "passive" => vec![[&b"\x05\x70\x01\xd2"[..], &u(target.into()), b"\x0b"].concat()],
                    "declarative" => vec![[&b"\x03\0\x01"[..], &u(target.into())].concat()],
                    _ => Vec::new(),
                };
                if place == "code" {
                    functions.push((
                        "result",
                        0,
                        vec![0, 0xd2, 0x80 | target, 0x80, 0x80, 0x80, 0, 0x1a, 0x41, 0x2a, 0x0b],
                    ));
                }
                let global = [&b"\xd2"[..], &u(target.into()), b"\x0b"].concat();
                let globals: &[(&str, &[u8], &[u8])] =
                    if place == "global" { &[("value", b"\x70\0", &global)] } else { &[] };
                let bodies: Vec<_> = functions.iter().map(|(n, ty, body)| (*n, *ty, body.as_slice())).collect();
                let element_refs: Vec<_> = elements.iter().map(Vec::as_slice).collect();
                let obj = t.object(
                    "references",
                    &Object {
                        types: &[I32_RESULT],
                        imports,
                        functions: &bodies,
                        globals,
                        elements: &element_refs,
                        features: &["reference-types"],
                        ..Object::default()
                    },
                );
                if place == "code" {
                    let before: usize = functions[..functions.len() - 1].iter().map(|f| blob(&f.2).len()).sum();
                    let offset = u(functions.len() as u32).len() + before + 1 + 2;
                    let symbol = if imported { 0 } else { index };
                    relocate(&obj, 10, &[&[&[0][..], &u(offset as u32), &u(symbol.into())].concat()]);
                }
                let host = "{env:{host:()=>42}}";
                let warm_flags = [&["--incremental", "--allow-undefined"][..], flags].concat();
                let (out, _) = t.warm(std::slice::from_ref(&obj), &warm_flags, &format!("refs-{place}-{imported}"));
                assert_eq!(execute(&out, expr, host), 42, "{context}: warm");
                let part = t.link(&[obj], &["-r"], "refs.o");
                let part = t.link(&[part], &["-r"], "refs2.o");
                let out = t.link(&[part], &[&["--allow-undefined"][..], flags].concat(), "out.wasm");
                assert_eq!(execute(&out, expr, host), 42, "{context}: partial");
            }
        }
    }
}

#[test]
fn archived_providers_change_signature_between_warm_links() {
    let Some(t) = Scratch::new(&["clang", "llvm-ar"], false) else { return };
    let consumer = t.compile(
        "warm-caller",
        "extern int host(void); int (*ptr)(void)=host; int result(void){return host();} int indirect(void){return ptr();}",
        &[],
    );
    let flags = ["--incremental", "--export=result", "--export=indirect", "--export=host"];
    for (step, mismatch) in [false, true, false, true].into_iter().enumerate() {
        let source = if mismatch { "int host(int x) {return x;}" } else { "int host(void) {return 42;}" };
        let provider = t.compile("warm-provider", source, &[]);
        let lib = t.archive("provider.a", &[provider]);
        let (out, log) = t.warm(&[consumer.clone(), lib], &flags, "signature-history");
        if mismatch {
            assert!(traps(&out, "e.result()", "{}") && traps(&out, "e.indirect()", "{}"), "step {step}: {log}");
        } else {
            assert_eq!(
                execute(&out, "[e.result(),e.indirect()]", "{}"),
                serde_json::json!([42, 42]),
                "step {step}: {log}"
            );
        }
    }
}

#[test]
fn failed_warm_kind_edits_keep_the_previous_module() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let good = t.object(
        "good",
        &Object { types: &[I32_RESULT], imports: &[("same", 0, "env", "same", b"\0")], ..Object::default() },
    );
    let bad = t.object("bad", &Object { imports: &[("same", 2, "env", "same", b"\x7f\0")], ..Object::default() });
    let out = t.path("warm.wasm");
    let cache = t.path("cache");
    let link = |inputs: &[PathBuf]| {
        let mut command: Command = Linker::Bald.command();
        command.env("BALD_CACHE", &cache).args(["--no-entry", "--allow-undefined", "--no-gc-sections"]);
        command.args(inputs).arg("-o").arg(&out).output().unwrap()
    };
    assert!(link(std::slice::from_ref(&good)).status.success());
    let before = std::fs::read(&out).unwrap();
    let failed = link(&[good.clone(), bad]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("symbol kind mismatch"));
    assert_eq!(std::fs::read(&out).unwrap(), before);
    assert!(link(&[good]).status.success());
    assert_eq!(std::fs::read(&out).unwrap(), before);
    assert_eq!(execute(&out, "true", "{env:{same:()=>42}}"), true);
}
