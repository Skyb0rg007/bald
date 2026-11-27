#![cfg(target_os = "linux")]

use crate::w2_support::{BALD, LLD, W, custom_sections, execute, read, tool, tool_in, width, yaml_values};
use bald_test_support_wasm_objects::node_runs_wasm64;
use serde_json::json;
use std::process::Command;

/// The data segment offsets, section bodies and DWARF variable addresses of
/// the object `path`.
fn placement(path: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let yaml = tool("obj2yaml", &[path]).stdout;
    let data = &yaml[yaml.find("Type:            DATA").unwrap()..yaml.find("Name:            linking").unwrap()];
    let offsets =
        yaml_values(data, "Value").into_iter().filter(|v| v.chars().all(|c| c.is_ascii_digit())).map(String::from);
    let bodies = yaml_values(&yaml, "Body").into_iter().map(String::from);
    let dwarf = tool("llvm-dwarfdump", &["--debug-info", path]).stdout;
    let locations = dwarf
        .lines()
        .filter_map(|line| line.split_once("DW_AT_location").map(|(_, rest)| rest.trim_start()))
        .filter_map(|rest| rest.strip_prefix("(DW_OP_addr 0x")?.split_once(')').map(|(hex, _)| hex))
        .filter(|hex| !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
        .map(|hex| format!("DW_OP_addr 0x{hex}"));
    (offsets.collect(), bodies.collect(), locations.collect())
}

/// wasm-ld -r still lays out its data segments in memory: the segment
/// offsets, the addresses that code, data and DWARF hold, and so the data
/// symbol addresses that llvm-dwarfdump and llvm-nm show, all agree.
/// Relinking either output with either linker gives the same program.
#[test]
fn partial_places_data_segments_like_wasm_ld() {
    let Some(w) = W::new(&["obj2yaml", "llvm-dwarfdump"]) else { return };
    let a = w.obj(
        "place_a",
        "const char *msg = \"hi\"; int pad[5] = {1}; int counter = 7;\
         int *where = &pad[3]; int get(void){ return counter + pad[0] + msg[1] + (where - pad); }",
        &["-g"],
    );
    let b = w.obj(
        "place_b",
        "int other[3] = {4, 5, 6}; int zeros[8];\
         int get(void); int result(void){ return get() * 100 + other[2] + zeros[7]; }",
        &["-g"],
    );
    let partials = [BALD, LLD].map(|linker| w.partial(&[&a, &b], &[], linker));
    let expected = placement(&partials[1]);
    let mut unique = expected.0.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), expected.0.len(), "{expected:?}");
    assert_eq!(placement(&partials[0]), expected);
    for partial in &partials {
        for linker in [BALD, LLD] {
            let out = w.link(&[partial], &["--export=result"], linker);
            assert_eq!(execute(&out, "e.result()"), json!(11606), "{partial} {linker:?}");
        }
    }
}

fn dwarf_verifies(path: &str) -> bool {
    tool_in(Command::new("llvm-dwarfdump"), &["--verify", path], None).stdout.contains("No errors.")
}

/// Like wasm-ld -r, one output section per custom-section name, with
/// section-relative offsets rebased into it.
#[test]
fn partial_concatenates_debug_sections() {
    let Some(w) = W::new(&["llvm-dwarfdump"]) else { return };
    let a = w.obj("dwarf_a", "int helper(int x){ int y = x + 1; return y; }", &["-g"]);
    let b = w.obj("dwarf_b", "int helper(int); int result(void){ return helper(41); }", &["-g"]);
    for linker in [BALD, LLD] {
        let partial = w.partial(&[&a, &b], &[], linker);
        let data = read(&partial);
        let names: Vec<String> = custom_sections(&data).into_iter().map(|(name, _)| name).collect();
        for name in [".debug_info", "reloc..debug_info"] {
            assert_eq!(names.iter().filter(|n| *n == name).count(), 1, "{linker:?} {names:?}");
        }
        assert!(dwarf_verifies(&partial), "{linker:?}");
        let units = tool("llvm-dwarfdump", &["--debug-info", &partial]).stdout;
        assert_eq!(units.matches("DW_TAG_compile_unit").count(), 2, "{linker:?}");
        assert!(units.contains("\"result\""));
        let out = w.link(&[&partial], &["--export=result"], linker);
        assert_eq!(execute(&out, "e.result()"), json!(42));
        assert!(dwarf_verifies(&out), "{linker:?}");
    }
}

#[test]
fn partial_link_chains_and_late_resolution() {
    let Some(w) = W::new(&[]) else { return };
    let caller =
        w.obj("caller", "extern int helper(int); extern int data; int result(void) { return helper(data); }", &["-g"]);
    let helper = w.obj("helper", "int helper(int n) { return n*2; }", &["-g"]);
    let data = w.obj("data", "int data = 21;", &["-g"]);
    for first in [BALD, LLD] {
        let one = w.partial(&[&caller], &[], first);
        let missing = w.fail(BALD, &["--no-entry", "--export=result", &one, "-o", &w.path("bad.wasm")]);
        assert!(missing.stderr.contains("undefined symbol"), "{}", missing.stderr);
        for second in [BALD, LLD] {
            let two = w.partial(&[&one, &helper], &[], second);
            w.compare(&[&two, &data], &["--export=result"], "e.result()", json!(42));
        }
    }
}

#[test]
fn partial_comdat_constructors_and_function_pointers() {
    let Some(w) = W::new(&[]) else { return };
    let objects: Vec<String> = [
        ("a", "extern \"C\" int a(){return twice(10);}"),
        ("b", "extern \"C\" int b(){return twice(11);}"),
        ("c", "extern \"C\" int c(){return twice(21);}"),
    ]
    .iter()
    .map(|(name, source)| {
        let source = format!("template<class T> __attribute__((noinline)) T twice(T x){{return x*2;}} {source}");
        w.compile_with("clang", &format!("{name}.cc"), &source, &["--target=wasm32", "-O1", "-g"])
    })
    .collect();
    let entry = w.obj(
        "entry",
        "extern int a(void), b(void), c(void);
         int (*volatile ptr)(void) = a;
         volatile int initialized;
         __attribute__((constructor)) void init(void) { initialized=ptr()+b(); }
         int result(void) { return initialized+c(); }",
        &["-g"],
    );
    for producer in [BALD, LLD] {
        let combined = w.partial(&[&objects[0], &objects[1], &entry], &[], producer);
        w.compare(&[&combined, &objects[2]], &["--export=result"], "e.result()", json!(84));
    }
}

#[test]
fn partial_pic_weak_and_strong_override() {
    let Some(w) = W::new(&[]) else { return };
    let weak = w.obj("weak", "__attribute__((weak)) int helper(void) { return 1; }", &[]);
    let caller = w.obj(
        "caller",
        "extern int helper(void); extern int data;
         extern int absent(void) __attribute__((weak));
         int result(void) { return absent ? 0 : helper()+data; }",
        &["-fPIC"],
    );
    let strong = w.obj("strong", "int helper(void) { return 21; } int data=21;", &[]);
    for producer in [BALD, LLD] {
        let combined = w.partial(&[&caller, &weak], &[], producer);
        w.compare(&[&combined, &strong], &["--export=result"], "e.result()", json!(42));
    }
}

#[test]
fn partial_archive_selection_and_forced_symbol() {
    let Some(w) = W::new(&[]) else { return };
    let caller = w.obj("caller", "extern int helper(void); int result(void){return helper();}", &[]);
    let helper = w.obj("helper", "int helper(void){return 42;}", &[]);
    let unused = w.obj("unused", "int force_me(void){return 9;} int should_stay_lazy(void){return 3;}", &[]);
    let archive = w.archive("library.a", &[&helper, &unused]);
    let combined = w.partial(&[&caller, &archive], &[], BALD);
    // Adding a definition of the unused member's symbol must not conflict.
    let duplicate = w.obj("duplicate", "int should_stay_lazy(void){return 4;}", &[]);
    w.compare(&[&combined, &duplicate], &["--export=result"], "e.result()", json!(42));
    for linker in [BALD, LLD] {
        let rejected = w.fail(linker, &["-r", "-u", "force_me", &caller, &archive, "-o", &w.path("invalid.o")]);
        assert!(rejected.stderr.contains("--undefined may not be used together"), "{linker:?}: {}", rejected.stderr);
    }
    let forced = w.partial(&[&caller, "--whole-archive", &archive, "--no-whole-archive"], &["--export=force_me"], BALD);
    w.compare(&[&forced], &["--export=result", "--export=force_me"], "[e.result(),e.force_me()]", json!([42, 9]));
}

#[test]
fn partial_full_thin_lto() {
    let Some(w) = W::new(&[]) else { return };
    for mode in ["-flto", "-flto=thin"] {
        let caller = w.obj("caller", "extern int helper(int); int result(void){return helper(21);}", &[mode]);
        let helper = w.obj("helper", "int helper(int n){return n*2;}", &[mode]);
        let combined = w.partial(&[&caller, &helper], &[], BALD);
        w.compare(&[&combined], &["--export=result"], "e.result()", json!(42));
    }
}

#[test]
fn partial_memory64_and_shared_tls() {
    let Some(w) = W::new(&[]) else { return };
    for target in ["wasm32", "wasm64"] {
        if target == "wasm64" && !node_runs_wasm64() {
            continue;
        }
        let obj = w.obj(
            "tls",
            "_Thread_local volatile long value = 42;
             _Thread_local volatile long zero;
             long result(void){return value+zero;}
             void set(long n){value=n;zero=1;}
             extern void __wasm_init_tls(void *);
             void reset(void *p){__wasm_init_tls(p);}",
            &[&format!("--target={target}"), "-matomics", "-mbulk-memory"],
        );
        let n = if target == "wasm64" { "n" } else { "" };
        for producer in [BALD, LLD] {
            let combined = w.partial(&[&obj], &["-m", target], producer);
            w.compare(
                &[&combined],
                &[
                    "-m",
                    target,
                    "--shared-memory",
                    "--max-memory=262144",
                    "--export=result",
                    "--export=set",
                    "--export=reset",
                ],
                &format!("Number((e.set(9{n}),e.reset(80000{n}),e.result()))"),
                json!(42),
            );
        }
    }
}

#[test]
fn partial_export_names_and_strip_debug() {
    let Some(w) = W::new(&[]) else { return };
    let obj = w.obj("alias", "__attribute__((export_name(\"answer\"))) int implementation(void){return 42;}", &["-g"]);
    for flags in [&[][..], &["--strip-debug"], &["--strip-all"]] {
        let combined = w.partial(&[&obj], flags, BALD);
        w.compare(&[&combined], &[], "e.answer()", json!(42));
    }
}

/// Does `stderr` start with a tool prefix, an optional `error[kind]`, and a
/// diagnostic about `-r` or `--relocatable`?
fn relocatable_diagnostic(stderr: &str) -> bool {
    let Some((head, rest)) = stderr.split_once(' ') else { return false };
    let message = match rest.strip_prefix("error[").and_then(|r| r.split_once("]: ")) {
        Some((kind, message)) if kind.chars().all(|c| c.is_ascii_lowercase() || c == '-') => message,
        _ if head.ends_with(':') => rest,
        _ => return false,
    };
    message.starts_with("-r ") || message.starts_with("--relocatable ")
}

/// The diagnostics are wasm-ld's (see
/// `relocatable_option_diagnostics_match_wasm_ld`).
#[test]
fn partial_rejects_final_layout_options() {
    let Some(w) = W::new(&[]) else { return };
    let obj = w.obj("a", "int result(void){return 42;}", &[]);
    let out = w.path("preserved.o");
    std::fs::write(&out, b"previous output").unwrap();
    for option in ["--gc-sections", "--shared-memory", "--global-base=1024", "--export-table", "--growable-table"] {
        let result = w.fail(BALD, &["-r", option, &obj, "-o", &out]);
        assert!(relocatable_diagnostic(&result.stderr), "{}", result.stderr);
        assert_eq!(read(&out), b"previous output");
    }
}

#[test]
fn partial_ignores_final_memory_layout_options() {
    let Some(w) = W::new(&[]) else { return };
    let lld_help = w.run(LLD, &["--help"]).stdout;
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let (link64, target64) = width(wide);
        let obj = w.obj("partial_layout", "int data=42; int result(void){return data;}", target64);
        let options = [
            "--import-table",
            "--import-memory",
            "--initial-memory=131072",
            "--max-memory=262144",
            "--stack-first",
            "--initial-heap=65536",
            "--page-size=1",
            "--table-base=5",
            "--no-growable-memory",
            "--global-base=0",
        ];
        let sets: Vec<Vec<&str>> =
            options.iter().map(|flag| vec![*flag]).chain([vec!["--page-size=1", "--import-memory"]]).collect();
        for flags in &sets {
            for linker in [BALD, LLD] {
                if linker == LLD && flags.iter().any(|flag| !lld_help.contains(flag.split('=').next().unwrap())) {
                    continue;
                }
                let partial = w.partial(&[&obj], &[&flags[..], link64].concat(), linker);
                for consumer in [BALD, LLD] {
                    let out = w.link(&[&partial], &[&["--export=result"][..], link64].concat(), consumer);
                    assert_eq!(execute(&out, "e.result()"), json!(42), "{wide} {flags:?} {linker:?} {consumer:?}");
                }
            }
        }
    }
}

#[test]
fn partial_retained_data_segment() {
    let Some(w) = W::new(&[]) else { return };
    let section = |kind: u8, payload: &[u8]| [&[kind, payload.len() as u8][..], payload].concat();
    let obj = w.path("retained.o");
    let output = [
        &b"\0asm\x01\0\0\0"[..],
        &section(2, &[&[1, 3][..], b"env", &[15], b"__linear_memory", &[2, 0, 0]].concat()),
        &section(11, &[1, 0, 0x41, 0, 0x0b, 4, 0x78, 0x56, 0x34, 0x12]),
        // Linking v2: no symbols; one aligned data segment with RETAIN (bit 2).
        &section(0, &[&[7][..], b"linking", &[2, 8, 1, 0, 5, 5, 1, 1], b"x", &[2, 4]].concat()),
    ]
    .concat();
    std::fs::write(&obj, output).unwrap();
    for inputs in [obj.clone(), w.partial(&[&obj], &[], BALD)] {
        let out = w.link(&[&inputs], &["--gc-sections", "--no-stack-first", "--global-base=1024"], BALD);
        assert_eq!(execute(&out, "new DataView(e.memory.buffer).getUint32(1024,true)"), json!(0x12345678));
    }
}
