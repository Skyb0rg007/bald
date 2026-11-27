#![cfg(target_os = "linux")]
use std::path::Path;
use std::process::Command;

use crate::harness::{W, custom_sections, execute_with, leb, node_json, payload};
use bald_test_support_wasm_objects::LINKERS;
use bald_test_support_wasm_objects::Linker;
use bald_test_support_wasm_objects::read_u;

fn dwarfdump(args: &[&str], out: &Path) -> String {
    let output = Command::new("llvm-dwarfdump").args(args).arg(out).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The `DW_OP_WASM_location 0x3` global indices of the frame bases.
fn frame_bases(out: &Path) -> Vec<u64> {
    let dump = dwarfdump(&["--debug-info"], out);
    dump.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("DW_AT_frame_base")?.trim_start();
            let hex = rest.strip_prefix("(DW_OP_WASM_location 0x3 0x")?;
            let digits: String = hex.chars().take_while(char::is_ascii_hexdigit).collect();
            Some(u64::from_str_radix(&digits, 16).unwrap())
        })
        .collect()
}

#[test]
fn debug_relocations_and_stripping() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let a = t.obj("debug_a", "extern int twice(int); int result(void) { return twice(21); }", &["-g"]);
    let b = t.obj("debug_b", "int twice(int n) { return n*2; }", &["-g"]);
    let inputs = [a, b];
    let out = t.link(&inputs, &["--export=result"], Linker::Bald);
    assert_eq!(execute_with(&out, "e.result()", "{}"), 42);
    assert!(dwarfdump(&["--verify"], &out).contains("No errors."));
    let sections = custom_sections(&out);
    assert!(sections.contains_key(".debug_info"));
    assert!(sections.contains_key("producers"));
    for flag in ["--strip-debug", "--strip-all"] {
        let out = t.link(&inputs, &["--export=result", flag], Linker::Bald);
        assert!(!custom_sections(&out).contains_key(".debug_info"), "{flag}");
        assert_eq!(execute_with(&out, "e.result()", "{}"), 42, "{flag}");
    }
}

/// wasm-ld writes -2 into .debug_ranges/.debug_loc and -1 into other DWARF
/// sections for collected functions and data.
#[test]
fn debug_relocations_against_dead_symbols_use_tombstones() {
    let Some(t) = W::new() else { return };
    let source = "extern int ext(int);
        int dead(int x){int y=ext(x); y=ext(y*3); return ext(y)+x;}
        static int table[4]={1,2,3,4}; int dead_data(int x){return table[x];}
        int result(int x){int y=ext(x); y=ext(y*3); return ext(y)+x;}
        int other(int x){return x+1;}";
    for dwarf in ["-gdwarf-4", "-gdwarf-5"] {
        let obj = t.obj("tombstones", source, &["-O2", dwarf]);
        let flags = ["--export=result", "--export=other", "--allow-undefined"];
        let sections: Vec<_> = LINKERS
            .iter()
            .map(|&linker| custom_sections(&t.link(std::slice::from_ref(&obj), &flags, linker)))
            .collect();
        let names: Vec<_> = sections[1].keys().filter(|name| name.starts_with(".debug_")).collect();
        assert!(names.iter().any(|name| *name == ".debug_info"));
        for name in names {
            assert_eq!(sections[0].get(name), sections[1].get(name), "{dwarf} {name}");
        }
        let contains = |name: &str, needle: &[u8]| sections[0][name].windows(needle.len()).any(|w| w == needle);
        if dwarf == "-gdwarf-4" {
            assert!(contains(".debug_ranges", b"\xfe\xff\xff\xff\xfe\xff\xff\xff"));
            assert!(contains(".debug_loc", b"\xfe\xff\xff\xff"));
        }
        assert!(contains(".debug_line", b"\xff\xff\xff\xff"), "{dwarf}");
    }
}

#[test]
fn debug_tls_variable_locations() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let source = "_Thread_local int tv = 3; int pad[64] = {1}; int run(void){ return tv + pad[0]; }";
    for wide in [false, true] {
        if wide && !bald_test_support_wasm_objects::node_runs_wasm64() {
            continue;
        }
        for shared in [false, true] {
            for imported in [false, true] {
                let mut compile_flags = vec!["-g"];
                if wide {
                    compile_flags.push("--target=wasm64");
                }
                if shared {
                    compile_flags.extend(["-matomics", "-mbulk-memory"]);
                }
                let obj = t.obj("dbgtls", source, &compile_flags);
                let mut flags = vec!["--export=run"];
                if wide {
                    flags.push("-mwasm64");
                }
                if shared {
                    flags.push("--shared-memory");
                }
                flags.push("--max-memory=262144");
                if imported {
                    flags.push("--import-memory");
                }
                let mut locations = Vec::new();
                for linker in LINKERS {
                    let out = t.link(std::slice::from_ref(&obj), &flags, linker);
                    let dump = dwarfdump(&["--name=tv"], &out);
                    let line = dump.lines().find(|line| line.contains("DW_AT_location")).unwrap();
                    let open = line.find('(').unwrap();
                    locations.push(line[open + 1..line.rfind(')').unwrap()].to_owned());
                    let imports = if imported {
                        let pages = if wide { "4n" } else { "4" };
                        let address = if wide { ",address:'i64'" } else { "" };
                        format!(
                            "{{env:{{memory:new WebAssembly.Memory({{initial:{pages},maximum:{pages},shared:{shared}{address}}})}}}}"
                        )
                    } else {
                        "{}".to_owned()
                    };
                    assert_eq!(execute_with(&out, "e.run()", &imports), 4, "{wide} {shared} {imported} {linker:?}");
                }
                let context = format!("wide {wide} shared {shared} imported {imported}: {locations:?}");
                if shared {
                    assert_eq!(locations[0].split_once(", ").unwrap().1, locations[1].split_once(", ").unwrap().1);
                    assert!(locations[0].contains("DW_OP_addr 0x0,"), "{context}");
                } else {
                    // No __tls_base exists; both writers use an unresolved
                    // debug-only global tombstone rather than a fake address.
                    assert_eq!(locations[0].split(", ").next(), locations[1].split(", ").next(), "{context}");
                }
            }
        }
    }
}

/// -fdebug-types-section puts each type unit in a COMDAT custom section;
/// only the first copy of a type unit is kept.
#[test]
fn debug_type_unit_comdat_sections() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let header = "struct Foo { int a; int b; };";
    let sources = [
        format!(
            "{header}inline int get(Foo f){{return f.a+f.b;}} int use(Foo f){{return get(f);}} \
             extern \"C\" int result(void){{Foo f{{20,22}}; return use(f);}}"
        ),
        format!("{header}int use2(Foo f){{return f.a;}}"),
    ];
    for dwarf in ["-gdwarf-4", "-gdwarf-5"] {
        let objects: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(i, source)| {
                let args =
                    ["--target=wasm32-unknown-unknown", "-O1", "-ffunction-sections", dwarf, "-fdebug-types-section"];
                t.compile(&format!("types_{i}.cc"), source, &args)
            })
            .collect();
        for flags in [&[][..], &["-O0"]] {
            let mut sections = Vec::new();
            for linker in LINKERS {
                let out = t.link(&objects, &[&["--export=result"], flags].concat(), linker);
                assert_eq!(execute_with(&out, "e.result()", "{}"), 42);
                // LLVM 22's verifier rejects legal suffix-pooled DWARF 5
                // strings (Foo inside a mangled name) from both linkers.
                // Verify unmerged strings, and compare every debug payload
                // against wasm-ld in both optimized and unmerged output.
                if dwarf == "-gdwarf-4" || !flags.is_empty() {
                    assert!(dwarfdump(&["--verify"], &out).contains("No errors."), "{dwarf} {flags:?} {linker:?}");
                } else {
                    let dump = dwarfdump(&["--name=Foo"], &out);
                    assert!(
                        dump.lines().any(|l| l.trim_start().starts_with("DW_AT_name") && l.ends_with("(\"Foo\")")),
                        "{linker:?}: {dump}"
                    );
                }
                sections.push(custom_sections(&out));
            }
            for (name, payload) in &sections[1] {
                if name.starts_with(".debug_") {
                    assert_eq!(sections[0].get(name), Some(payload), "{dwarf} {flags:?} {name}");
                }
            }
        }
    }
}

/// PIC imports follow the reference's current order. A nonzero defined stack
/// pointer, after an ordinary imported global, checks that an unvisited
/// DWARF reference never falls back to addend zero.
#[test]
fn debug_frame_base_names_the_stack_pointer() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let leaf = t.obj("fb_leaf", "int g; int leaf(void) { return g + 1; }", &["-g", "-fPIC"]);
    let framed =
        t.obj("fb_framed", "int frame(int i) { volatile char b[64]; b[i] = i; return b[i]; }", &["-g", "-fPIC"]);
    let host = t.compile(
        "fb_host.s",
        ".globaltype host, i32\n.import_module host, env\n.import_name host, host\n.globl use_host\nuse_host:\n\
         .functype use_host () -> (i32)\nglobal.get host\nend_function\n",
        &["--target=wasm32-unknown-unknown"],
    );
    let inputs = [host, leaf, framed];
    for pic in [true, false] {
        let mut observed = Vec::new();
        for linker in [Linker::Lld, Linker::Bald] {
            let flags: &[&str] = if pic { &["--shared"] } else { &["--allow-undefined", "--export=__stack_pointer"] };
            let out = t.link(&inputs, &[&["--export-all"], flags].concat(), linker);
            let stack_pointer = if pic {
                let js = "console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(\
                          require('fs').readFileSync(process.argv[1]))).filter(i=>i.kind=='global').map(i=>i.name)))";
                let imports = node_json(&[], js, &[&out]);
                imports.as_array().unwrap().iter().position(|name| name == "__stack_pointer").unwrap() as u64
            } else {
                let exports = payload(&out, 7);
                let (count, mut pos) = read_u(&exports, 0);
                let mut index = None;
                for _ in 0..count {
                    let (length, start) = read_u(&exports, pos);
                    let label = &exports[start..start + length as usize];
                    pos = start + length as usize;
                    let kind = exports[pos];
                    let (value, next) = leb(&exports, pos + 1);
                    pos = next;
                    if kind == 3 && label == b"__stack_pointer" {
                        index = Some(value);
                    }
                }
                let index = index.unwrap();
                assert_ne!(index, 0, "{linker:?}");
                index
            };
            assert_eq!(frame_bases(&out), [stack_pointer; 2], "pic {pic} {linker:?}");
            observed.push(stack_pointer);
        }
        assert_eq!(observed[0], observed[1], "pic {pic}");
    }
}

/// As in current wasm-ld, a frame base naming a `__stack_pointer` that the
/// output does not have, because no code uses it, gets the -1 tombstone; one
/// that an export keeps names it.
#[test]
fn debug_frame_base_of_an_absent_stack_pointer_is_a_tombstone() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let leaf = t.obj("fb_unused", "int g; int leaf(void) { return g + 1; }", &["-g"]);
    let pic = t.obj("fb_unused_pic", "int g; int leaf(void) { return g + 1; }", &["-g", "-fPIC"]);
    let cases: [(&_, &[&str], u64); 5] = [
        (&leaf, &["--export=leaf"], 0xffffffff),
        (&leaf, &["--export=leaf", "--export-dynamic"], 0),
        (&leaf, &["--export=leaf", "--export-if-defined=__stack_pointer"], 0),
        (&pic, &["--shared", "--export-all"], 0xffffffff),
        (&pic, &["--pie", "--import-memory", "--export=leaf"], 0xffffffff),
    ];
    for (obj, flags, base) in cases {
        for linker in LINKERS {
            let out = t.link(std::slice::from_ref(obj), flags, linker);
            assert_eq!(frame_bases(&out), [base], "{flags:?} {linker:?}");
        }
    }
}
