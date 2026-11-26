//! Unchanged function-offset consumers (a custom section and a debug
//! section) across chained edits of a preceding CODE body that cross LEB
//! size boundaries, checked against scratch links and re-run under Node.

use bald_test_support_wasm_objects::{
    I32_RESULT, Object, Scratch, custom, execute, node_runs_wasm64, parts, read_u, relocate_custom,
};
use std::path::Path;

fn field(path: &Path, label: &str) -> u64 {
    let bytes = custom(path, label);
    let mut value = [0; 8];
    value[..bytes.len()].copy_from_slice(&bytes);
    u64::from_le_bytes(value)
}

#[test]
fn function_offset_consumers_follow_independent_code_boundaries_after_chained_edits() {
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let Some(t) = Scratch::new(&[], false) else { return };
        let (kind, width) = if wide { (22u8, 8) } else { (8, 4) };
        let features: &[&str] = if wide { &["memory64"] } else { &[] };
        let wasm64: &[&str] = if wide { &["-mwasm64"] } else { &[] };
        for partial in [0, 2] {
            for mode in ["plain", "retained", "compressed"] {
                let compressed = mode == "compressed";
                let zeros = vec![0; width];
                let refs = t.object(
                    "refs",
                    &Object {
                        types: &[I32_RESULT],
                        imports: &[("target", 0, "env", "target", b"\0")],
                        custom: &[("metadata", &zeros), (".debug_test", &zeros)],
                        features,
                        memory64: wide,
                        ..Object::default()
                    },
                );
                relocate_custom(&refs, "metadata", &[&[kind, 0, 0, 0]]);
                relocate_custom(&refs, ".debug_test", &[&[kind, 0, 0, 0]]);
                let target = t.object(
                    "target",
                    &Object {
                        types: &[I32_RESULT],
                        functions: &[("target", 0, b"\0\x41\x2a\x0b")],
                        features,
                        memory64: wide,
                        ..Object::default()
                    },
                );
                let label = format!("warm-{wide}-{partial}-{mode}");
                for size in [4, 124, 125, 126, 127, 128, 255, 0, 4] {
                    let context = format!("wide {wide} partial {partial} {mode} size {size}");
                    let body = [&b"\0"[..], &vec![1; size], b"\x41\0\x0b"].concat();
                    let prefix = t.object(
                        "prefix",
                        &Object {
                            types: &[I32_RESULT],
                            functions: &[("prefix", 0, &body)],
                            features,
                            memory64: wide,
                            ..Object::default()
                        },
                    );
                    let mut inputs = if size > 0 {
                        vec![prefix, target.clone(), refs.clone()]
                    } else {
                        vec![target.clone(), refs.clone()]
                    };
                    for step in 0..partial {
                        inputs = vec![t.link(&inputs, &[&["-r"], wasm64].concat(), &format!("partial-{step}.o"))];
                    }
                    let mut flags = vec!["--export=target", "--incremental"];
                    if size > 0 {
                        flags.push("--export=prefix");
                    }
                    if mode == "retained" {
                        flags.push("--emit-relocs");
                    }
                    flags.extend(wasm64);
                    if compressed {
                        flags.extend(["--compress-relocations", "--strip-debug"]);
                    }
                    let (output, _) = t.warm(&inputs, &flags, &label);
                    let code = parts(&output).into_iter().find(|(id, _)| *id == 10).unwrap().1;
                    let (count, at) = read_u(&code, 0);
                    assert_eq!(count, if size > 0 { 2 } else { 1 }, "{context}");
                    let (first_size, at) = read_u(&code, at);
                    let (second_size, start) =
                        if size > 0 { read_u(&code, at + first_size as usize) } else { (first_size, at) };
                    let second = &code[start..start + second_size as usize];
                    assert!(second.starts_with(b"\0\x41\x2a") && second.ends_with(b"\x0b"), "{context}");
                    assert_eq!(field(&output, "metadata"), start as u64, "{context}");
                    if !compressed {
                        assert_eq!(field(&output, ".debug_test"), start as u64, "{context}");
                    }
                    let (_, log) = t.warm(&inputs, &flags, &label);
                    assert!(log.contains("null-link:"), "{context}: {log}");
                    // Module validation also covers memory64 when no memory is required.
                    assert_eq!(execute(&output, "e.target()", "{}"), 42, "{context}");
                }
            }
        }
    }
}
