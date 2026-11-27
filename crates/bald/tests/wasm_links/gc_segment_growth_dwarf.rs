//! Runtime segment operands that grow when segments are renumbered, and the
//! function offsets and DWARF addresses that must follow (or forbid) it.

use bald_test_support_wasm_objects::gc_links::{GcLinks, each_width};
use bald_test_support_wasm_objects::gc_objects::{ARRAY, Body, GcObject, I32, func};
use bald_test_support_wasm_objects::{blob, cat, custom, is_custom, name, parts, u, write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn result_type() -> Vec<u8> {
    func(&[], &[I32])
}

fn code(path: &Path) -> Vec<u8> {
    parts(path).into_iter().find(|(kind, _)| *kind == 10).unwrap().1
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// The starts of the non-overlapping occurrences of `needle`.
fn occurrences(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while let Some(found) = haystack[at..].windows(needle.len()).position(|window| window == needle) {
        starts.push(at + found);
        at += found + needle.len();
    }
    starts
}

/// Appends an empty `.debug_test` custom section to `path`.
fn add_debug_section(path: &Path) {
    let mut sections = parts(path);
    sections.push((0, name(".debug_test")));
    write(path, &sections);
}

fn compile(g: &GcLinks, label: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = g.path(&format!("{label}.c"));
    std::fs::write(&c, source).unwrap();
    let object = g.path(&format!("{label}.o"));
    let target = if g.wide { "--target=wasm64-unknown-unknown" } else { "--target=wasm32-unknown-unknown" };
    let output =
        Command::new("clang").args([target, "-O1", "-c"]).args(flags).arg(&c).arg("-o").arg(&object).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    object
}

fn dwarfdump(args: &[&str], path: &Path) -> String {
    let output = Command::new("llvm-dwarfdump").args(args).arg(path).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "{args:?}: {text}");
    text
}

/// The hex values of the `attributes` in a `--debug-info` dump.
fn pcs(dump: &str, attributes: &[&str]) -> Vec<u64> {
    let mut values = Vec::new();
    for line in dump.lines() {
        let Some((attribute, rest)) = line.trim_start().split_once(char::is_whitespace) else { continue };
        if !attributes.contains(&attribute) {
            continue;
        }
        let rest = rest.trim_start();
        if let Some(hex) = rest.strip_prefix("(0x").and_then(|hex| hex.strip_suffix(')')) {
            values.push(u64::from_str_radix(hex, 16).unwrap());
        }
    }
    values
}

/// The addresses of the rows of a `--debug-line` dump.
fn line_addresses(dump: &str) -> Vec<u64> {
    let mut addresses = Vec::new();
    for line in dump.lines() {
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next().and_then(|field| field.strip_prefix("0x")) else { continue };
        let numeric =
            |field: Option<&str>| field.is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
        if line.starts_with("0x")
            && numeric(fields.next())
            && numeric(fields.next())
            && let Ok(address) = u64::from_str_radix(address, 16)
        {
            addresses.push(address);
        }
    }
    addresses
}

#[test]
fn segment_operand_growth_preserves_relocations_and_function_offsets() {
    each_width(&[], |g| {
        let pad = g.object(
            "padding",
            GcObject { data: vec![vec![]; 130], elements: vec![b"\x05\x70\x00".to_vec(); 130], ..GcObject::default() },
        );
        for operand in [&b"\x00"[..], b"\x80\x00", b"\x80\x80\x00", b"\x80\x80\x80\x00", b"\x80\x80\x80\x80\x00"] {
            // Compact input grows across the body-size LEB boundary.
            let body = Body::new()
                .op(&cat(&[b"\xfc\x09", operand, b"\xfc\x0d", operand, b"\x10"]))
                .sym(0, "hidden")
                .op(b"\x1a")
                .op(&[1; 109]);
            let marker = body.data.len() as i64;
            let obj = g.object(
                "growth",
                GcObject {
                    types: vec![result_type()],
                    functions: vec![
                        ("hidden", 0, Body::new().op(b"\x41\x07").end()),
                        ("result", 0, body.op(b"\x41\x2a").end()),
                    ],
                    data: vec![vec![]],
                    elements: vec![b"\x05\x70\x00".to_vec()],
                    offsets: vec![("result", marker)],
                    ..GcObject::default()
                },
            );
            for partial in [false, true] {
                let mut inputs = vec![pad.clone(), obj.clone()];
                if partial {
                    let combined = g.link(&inputs, &["-r"], "first.o");
                    inputs = vec![g.link(&[combined], &["-r"], "second.o")];
                }
                for compressed in [false, true] {
                    let mut flags = vec!["--export=result", "--keep-section=offsets"];
                    if compressed {
                        flags.extend(["--strip-all", "--compress-relocations"]);
                    }
                    let out = g.link(&inputs, &flags, "out.wasm");
                    g.check(&out);
                    let code = code(&out);
                    let start = code.windows(3).position(|w| w == b"\x41\x2a\x0b").unwrap() as u64;
                    let mut offset = [0; 8];
                    let field = custom(&out, "offsets");
                    offset[..field.len()].copy_from_slice(&field);
                    assert_eq!(u64::from_le_bytes(offset), start, "{operand:x?} partial {partial} {flags:?}");
                }
            }
        }
    });
}

#[test]
fn segment_operand_growth_moves_unrelated_dwarf_addresses_exactly() {
    each_width(&["clang", "llvm-dwarfdump"], |g| {
        let debug = compile(g, "debug", "int value = 42; int result(void) { return value; }\n", &["-g"]);
        let pad = g.object("padding", GcObject { data: vec![b"x".to_vec(); 130], ..GcObject::default() });
        let growing = g.object(
            "growing",
            GcObject {
                types: vec![func(&[], &[])],
                functions: vec![("growing", 0, Body::new().op(b"\xfc\x09").data_index(0).end())],
                data: vec![b"x".to_vec()],
                ..GcObject::default()
            },
        );
        // LLVM's object reader cannot read declarative elements. Omit that
        // unrelated section only in the inspection copy; DWARF and code
        // payloads (and hence code-section-relative addresses) stay exact.
        let addresses = |path: &Path| {
            let inspection = g.path("inspect.wasm");
            let kept: Vec<_> = parts(path).into_iter().filter(|(kind, _)| *kind != 9).collect();
            write(&inspection, &kept);
            dwarfdump(&["--verify"], &inspection);
            let dump = dwarfdump(&["--debug-info", "--debug-line"], &inspection);
            let pcs = pcs(&dump, &["DW_AT_low_pc", "DW_AT_high_pc"]);
            let lines = line_addresses(&dump);
            assert!(pcs.len() >= 2 && lines.len() >= 2, "{dump}");
            [pcs, lines].concat()
        };
        let exports = ["--export=result", "--export=growing"];
        let baseline = addresses(&g.link(&[growing.clone(), debug.clone()], &exports, "out.wasm"));
        // Only the preceding operand grows: every DWARF address moves by
        // exactly one byte, including high_pc and end_sequence boundaries.
        let moved: Vec<u64> = baseline.iter().map(|pc| pc + 1).collect();
        for partial in [false, true] {
            let mut inputs = vec![pad.clone(), growing.clone(), debug.clone()];
            if partial {
                inputs = vec![g.link(&inputs, &["-r"], "debug-combined.o")];
            }
            let out = g.link(&inputs, &exports, "out.wasm");
            g.check(&out);
            assert_eq!(addresses(&out), moved, "partial {partial}");
        }
        // Partial linking can put the compact operand and real DWARF in one
        // input. Give its segment a low index instead of changing code sizes.
        let joint = g.link(&[growing, debug], &["-r"], "joint.o");
        for partial in [false, true] {
            let mut inputs = vec![pad.clone(), joint.clone()];
            if partial {
                inputs = vec![g.link(&inputs, &["-r"], "joint-again.o")];
            }
            let out = g.link(&inputs, &exports, "out.wasm");
            g.check(&out);
            assert_eq!(addresses(&out), baseline, "joint partial {partial}");
        }
    });
}

/// An external function-offset relocation in a retained debug section
/// forbids growing the function it names.
#[test]
fn segment_order_protects_external_dwarf_references() {
    each_width(&[], |g| {
        let pad =
            g.object("padding", GcObject { elements: vec![b"\x05\x70\x00".to_vec(); 130], ..GcObject::default() });
        let body = Body::new().op(b"\xfc\x0d").data_index(0).op(b"\x41\x2a").end();
        let body_bytes = body.data.clone();
        let obj = g.object(
            "growing",
            GcObject {
                types: vec![result_type()],
                functions: vec![("result", 0, body)],
                elements: vec![b"\x05\x70\x00".to_vec()],
                ..GcObject::default()
            },
        );
        let debug = g.object(
            "external_debug",
            GcObject {
                types: vec![result_type()],
                imports: vec![("result", 0)],
                offsets: vec![("result", 0)],
                ..GcObject::default()
            },
        );
        let renamed: Vec<_> = parts(&debug)
            .into_iter()
            .map(|(kind, payload)| {
                if is_custom(kind, &payload, "reloc.offsets") {
                    (kind, cat(&[&name("reloc..debug_test"), &payload[name("reloc.offsets").len()..]]))
                } else if is_custom(kind, &payload, "offsets") {
                    (kind, cat(&[&name(".debug_test"), &payload[name("offsets").len()..]]))
                } else {
                    (kind, payload)
                }
            })
            .collect();
        write(&debug, &renamed);
        for partial in [false, true] {
            let mut inputs = vec![pad.clone(), obj.clone(), debug.clone()];
            if partial {
                inputs = vec![g.link(&inputs, &["-r"], "external.o")];
            }
            let out = g.link(&inputs, &["--export=result"], "out.wasm");
            g.check(&out);
            assert!(contains(&code(&out), &body_bytes), "partial {partial}");
        }
        g.check(&g.link(&[pad, obj, debug], &["--export=result", "--strip-debug"], "out.wasm"));
    });
}

#[test]
fn segment_order_keeps_dwarf_covered_code_and_data_identity() {
    each_width(&[], |g| {
        let pad = g.object(
            "padding",
            GcObject {
                elements: vec![b"\x05\x70\x00".to_vec(); 130],
                data: vec![vec![0; 4]; 130],
                active_data: vec![b"active".to_vec()],
                ..GcObject::default()
            },
        );
        let body = Body::new()
            .op(b"\xfc\x0d")
            .data_index(0)
            .op(b"\x41\x00\x41\x01\xfb\x09")
            .ty(0)
            .data_index(0)
            .op(b"\x41\x00\xfb\x0b")
            .ty(0)
            .end();
        let expected = cat(&[b"\x01", &blob(&body.data)]);
        let obj = g.object(
            "debug",
            GcObject {
                types: vec![ARRAY.to_vec(), result_type()],
                functions: vec![("result", 1, body)],
                elements: vec![b"\x05\x70\x00".to_vec()],
                data: vec![b"\x2a\0\0\0".to_vec()],
                ..GcObject::default()
            },
        );
        add_debug_section(&obj);
        for partial in [false, true] {
            let mut inputs = vec![pad.clone(), obj.clone()];
            if partial {
                inputs = vec![g.link(&inputs, &["-r"], "debug-partial.o")];
            }
            let out = g.link(&inputs, &["--export=result"], "out.wasm");
            g.check(&out);
            assert_eq!(code(&out), expected, "partial {partial}");
            assert!(contains(&std::fs::read(&out).unwrap(), &name(".debug_test")));
        }
        g.check(&g.link(&[pad.clone(), obj.clone()], &["--export=result", "--strip-debug"], "out.wasm"));
        let combined = g.link(&[pad, obj.clone()], &["-r", "--strip-debug"], "stripped.o");
        g.check(&g.link(&[combined], &["--export=result"], "out.wasm"));
        // No growth: the debug section is retained.
        g.check(&g.link(&[obj], &["--export=result"], "out.wasm"));
    });
}

/// 128 distinct one-byte segment indices fit beside retained DWARF; 129
/// cannot fit in any order.
#[test]
fn segment_order_rejects_infeasible_dwarf_operand_widths() {
    each_width(&[], |g| {
        let labels: Vec<String> = (0..129).map(|i| format!("f{i}")).collect();
        for element in [false, true] {
            let objects: Vec<PathBuf> = labels
                .iter()
                .enumerate()
                .map(|(i, label)| {
                    let op: &[u8] = if element { b"\xfc\x0d" } else { b"\xfc\x09" };
                    let body = Body::new().op(op).data_index(0).op(b"\x41\x2a").end();
                    let obj = g.object(
                        &format!("debug{i}"),
                        GcObject {
                            types: vec![result_type()],
                            functions: vec![(label.as_str(), 0, body)],
                            elements: if element { vec![b"\x05\x70\x00".to_vec()] } else { vec![] },
                            data: if element { vec![] } else { vec![b"x".to_vec()] },
                            ..GcObject::default()
                        },
                    );
                    add_debug_section(&obj);
                    obj
                })
                .collect();
            for flags in [&[][..], &["-r"]] {
                let flags = [&["--export-all"], flags].concat();
                g.link(&objects[..128], &flags, "out.wasm");
                let error = g.link_error(&objects, &flags);
                assert!(error.contains("retained DWARF"), "element {element} {flags:?}: {error}");
            }
            let out = g.link(&objects, &["--export-all", "--strip-debug"], "out.wasm");
            assert_eq!(g.run(&out, "e.f128()", "{}"), 42, "element {element}");
        }
    });
}

/// Real Clang DWARF over code whose segment operands must grow: the link is
/// rejected (naming the input, function and width change) unless debug
/// information is stripped.
#[test]
fn unavoidable_operand_growth_under_real_dwarf_is_rejected() {
    each_width(&["clang", "llvm-dwarfdump"], |g| {
        // Replace equal-sized inline-assembly NOPs after compilation, so
        // Clang's real line program and function ranges are initially exact.
        let debug_object = |label: &str, count: usize| {
            let asm = vec!["nop"; 3 * count].join("\\n");
            let source = format!("int {label}(void) {{ __asm__ volatile(\"{asm}\"); return 42; }}\n");
            let compiled = compile(g, label, &source, &["-gdwarf-4"]);
            let literals = g.object(
                &format!("{label}-data"),
                GcObject { data: vec![b"x".to_vec(); count], modern: false, ..GcObject::default() },
            );
            let obj = g.link(&[compiled, literals], &["-r"], &format!("{label}-debug.o"));
            let nops = vec![1u8; 3 * count];
            let drops: Vec<u8> = (0..count as u32).flat_map(|i| cat(&[b"\xfc\x09", &u(i)])).collect();
            assert_eq!(nops.len(), drops.len());
            let rewritten: Vec<_> = parts(&obj)
                .into_iter()
                .map(|(kind, payload)| {
                    if kind != 10 {
                        return (kind, payload);
                    }
                    let matches = occurrences(&payload, &nops);
                    assert_eq!(matches.len(), 1, "{label}");
                    let first = matches[0];
                    (kind, cat(&[&payload[..first], &drops, &payload[first + nops.len()..]]))
                })
                .collect();
            write(&obj, &rewritten);
            obj
        };
        let padding = debug_object("padding", 128);
        let result = debug_object("result", 1);
        for (obj, label) in [(&padding, "padding"), (&result, "result")] {
            let out = g.link(std::slice::from_ref(obj), &[&format!("--export={label}")], "out.wasm");
            assert_eq!(g.run(&out, &format!("e.{label}()"), "{}"), 42);
            dwarfdump(&["--verify"], &out);
            if label == "result" {
                let dump = dwarfdump(&["--debug-info", "--debug-line"], &out);
                let (low, high, lines) =
                    (pcs(&dump, &["DW_AT_low_pc"]), pcs(&dump, &["DW_AT_high_pc"]), line_addresses(&dump));
                assert!(!low.is_empty() && !high.is_empty() && !lines.is_empty(), "{dump}");
                assert_eq!(high[0] - low[0], 7, "{dump}");
                assert_eq!(lines.iter().max().unwrap() - lines.iter().min().unwrap(), 6, "{dump}");
            }
        }
        let exports = ["--export=padding", "--export=result"];
        for flags in [&[][..], &["-r"]] {
            let message =
                g.preserved_error(&[padding.clone(), result.clone()], &[&exports, flags].concat(), "protected.wasm");
            for wanted in [&result.display().to_string()[..], "function 0", "(7 -> 8 bytes)", "retained DWARF"] {
                assert!(message.contains(wanted), "{flags:?} {wanted}: {message}");
            }
        }
        let out = g.link(&[padding, result], &[&exports[..], &["--strip-debug"]].concat(), "out.wasm");
        assert_eq!(g.run(&out, "e.padding()+e.result()", "{}"), 84);
        assert!(contains(&code(&out), b"\x00\xfc\x09\x80\x01\x41\x2a\x0b"));
    });
}
