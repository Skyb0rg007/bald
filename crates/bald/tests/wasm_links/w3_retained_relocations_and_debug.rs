//! `--emit-relocs` symbol tables and linking metadata, debug relocations,
//! data-segment merging and debug-string merging, compared with wasm-ld.
#![cfg(target_os = "linux")]

use crate::harness::{W, execute, execute_with, function_names, p, run_command, tool, wide_flag, wide_target, widths};
use bald_test_support_wasm_objects::{LINKERS, Linker, custom, read_u};
use std::collections::BTreeMap;
use std::process::Command;

const LLD: Linker = Linker::Lld;
const STRIP: [&[&str]; 2] = [&[], &["--strip-all", "--compress-relocations"]];

fn readobj(path: &std::path::Path) -> String {
    tool("llvm-readobj", &["--symbols", "--relocations", p(path)]).stdout
}

/// The `Symbol { ... }` blocks of an llvm-readobj listing, sorted, with
/// element indices masked and (unless `sections`) section symbols left out.
fn symbol_blocks(text: &str, sections: bool) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("  Symbol {") {
        let body = &rest[start + "  Symbol {".len()..];
        let end = body.find("\n  }").unwrap();
        let block = &body[..end];
        rest = &body[end..];
        if !sections && block.contains("Type: SECTION") {
            continue;
        }
        let mut masked = String::new();
        let mut remaining = block;
        while let Some(at) = remaining.find("ElementIndex: 0x") {
            masked.push_str(&remaining[..at]);
            masked.push_str("ElementIndex: <mapped>");
            let digits = &remaining[at + "ElementIndex: 0x".len()..];
            let length =
                digits.find(|c: char| !c.is_ascii_hexdigit() || c.is_ascii_lowercase()).unwrap_or(digits.len());
            remaining = &digits[length..];
        }
        masked.push_str(remaining);
        blocks.push(masked);
    }
    blocks.sort();
    blocks
}

/// Each input declares its own `__stack_pointer` and imported function;
/// like wasm-ld, the retained symbol table names each once.
#[test]
fn emit_relocs_lists_shared_undefined_symbols_once() {
    let Some(t) = W::with(&["llvm-readobj"]) else { return };
    let a = t.obj(
        "stack_a",
        "int b(int); int ext(int); int a(int x){volatile int buf[4]; buf[0]=x; return b(buf[0])+ext(x);}",
        &[],
    );
    let b = t.obj("stack_b", "int ext(int); int b(int x){volatile int buf[4]; buf[1]=x; return buf[1]+ext(1);}", &[]);
    for linker in LINKERS {
        let out = t.link(&[&a, &b], &["--export=a", "--emit-relocs", "--allow-undefined"], linker);
        let dump = readobj(&out);
        for symbol in ["__stack_pointer", "ext"] {
            let wanted = format!("Name: {symbol}");
            let count = dump.lines().filter(|l| l.starts_with(char::is_whitespace) && l.trim_start() == wanted).count();
            assert_eq!(count, 1, "{linker:?} {symbol}");
        }
        assert_eq!(execute_with(&out, "e.a(20)", "{env:{ext:x=>1}}"), 22);
    }
}

/// A decoded `linking` subsection: init functions as (priority, symbol
/// name), or COMDATs by name as (kind, function name or index).
#[derive(Debug, PartialEq)]
enum Linking {
    Raw(Vec<u8>),
    InitFuncs(Vec<(u32, String)>),
    Comdats(BTreeMap<String, Vec<(u8, String)>>),
}

fn linking_metadata(out: &std::path::Path, listing: &str) -> BTreeMap<u8, Linking> {
    let payload = custom(out, "linking");
    let (_, mut pos) = read_u(&payload, 0);
    let mut sections = BTreeMap::new();
    while pos < payload.len() {
        let kind = payload[pos];
        let (size, start) = read_u(&payload, pos + 1);
        pos = start + size as usize;
        sections.insert(kind, Linking::Raw(payload[start..pos].to_vec()));
    }
    if let Some(Linking::Raw(encoded)) = sections.get(&6) {
        let symbols: Vec<&str> = listing.lines().filter_map(|l| l.strip_prefix("    Name: ")).collect();
        let (count, mut pos) = read_u(encoded, 0);
        let mut init = Vec::new();
        for _ in 0..count {
            let (priority, next) = read_u(encoded, pos);
            let (index, next) = read_u(encoded, next);
            pos = next;
            init.push((priority, symbols[index as usize].to_owned()));
        }
        sections.insert(6, Linking::InitFuncs(init));
    }
    if let Some(Linking::Raw(encoded)) = sections.get(&7) {
        let names = function_names(out);
        let (count, mut pos) = read_u(encoded, 0);
        let mut groups = BTreeMap::new();
        for _ in 0..count {
            let (size, start) = read_u(encoded, pos);
            let group = String::from_utf8(encoded[start..start + size as usize].to_vec()).unwrap();
            let (_, next) = read_u(encoded, start + size as usize);
            let (n, next) = read_u(encoded, next);
            pos = next;
            let mut entries = Vec::new();
            for _ in 0..n {
                let kind = encoded[pos];
                let (index, next) = read_u(encoded, pos + 1);
                pos = next;
                entries.push((kind, if kind == 1 { names[&u64::from(index)].clone() } else { index.to_string() }));
            }
            groups.insert(group, entries);
        }
        sections.insert(7, Linking::Comdats(groups));
    }
    sections
}

#[test]
fn emit_relocs_retains_aliases_debug_globals_init_functions_and_comdats() {
    let Some(t) = W::with(&["llvm-readobj", "obj2yaml"]) else { return };
    let aliases = t.obj(
        "retained_aliases",
        "int value=21; extern int alias_value __attribute__((alias(\"value\"))); int result(int x){return value+x;} \
         extern int alias_result(int) __attribute__((alias(\"result\")));",
        &["-g"],
    );
    let cpp = t.obj(
        "retained_comdats",
        "template<class T> __attribute__((noinline)) T twice(T x){return x*2;} template<class T> T storage=3; \
         extern \"C\" int result(int x){return twice(x)+storage<int>;} \
         extern \"C\" __attribute__((constructor(123))) void init(){storage<int> =4;}",
        &["--driver-mode=g++", "-g"],
    );
    for obj in [&aliases, &cpp] {
        for flags in [&[][..], &["--no-gc-sections"], &["--no-merge-data-segments"]] {
            let mut listings = Vec::new();
            let mut metadata = Vec::new();
            for linker in [LLD, Linker::Bald] {
                let out = t.link(&[obj], &[&["--export=result", "--emit-relocs"], flags].concat(), linker);
                let listing = readobj(&out).split_once("Format:").unwrap().1.to_owned();
                metadata.push(linking_metadata(&out, &listing));
                listings.push(listing);
                tool("obj2yaml", &[p(&out)]);
            }
            assert_eq!(symbol_blocks(&listings[0], false), symbol_blocks(&listings[1], false), "{obj:?} {flags:?}");
            if obj == &aliases {
                assert!(listings[1].contains("Name: alias_value"));
                assert!(listings[1].contains("Name: alias_result"));
            } else {
                for kind in [6, 7] {
                    assert!(metadata[0].contains_key(&kind), "{kind} {flags:?}");
                    assert_eq!(metadata[0][&kind], metadata[1][&kind], "{kind} {flags:?}");
                }
            }
        }
    }
}

#[test]
fn retained_debug_relocations_name_synthetic_globals() {
    let Some(t) = W::with(&["llvm-readobj", "obj2yaml"]) else { return };
    let obj = t.assembled(
        "debug_globals",
        ".globaltype __stack_pointer, i32\n.globaltype __tls_base, i32, immutable\n\
         .globl result\nresult:\n.functype result () -> (i32)\ni32.const 42\nend_function\n\
         .section .debug_test,\"\",@\n.int32 __stack_pointer\n.int32 __tls_base\n",
        &[],
    );
    let mut dumps = Vec::new();
    for linker in [LLD, Linker::Bald] {
        let out = t.link(&[&obj], &["--export-all", "--emit-relocs"], linker);
        dumps.push(readobj(&out).split_once("Format:").unwrap().1.to_owned());
        tool("obj2yaml", &[p(&out)]);
    }
    for dump in &dumps {
        assert!(dump.contains("R_WASM_GLOBAL_INDEX_I32 __stack_pointer"), "{dump}");
        assert!(dump.contains("R_WASM_GLOBAL_INDEX_I32 __tls_base"), "{dump}");
        assert_eq!(dump.matches("R_WASM_GLOBAL_INDEX_I32").count(), 2, "{dump}");
    }
    assert_eq!(symbol_blocks(&dumps[0], true), symbol_blocks(&dumps[1], true));
}

#[test]
fn emit_relocs_outputs_stay_readable_by_llvm() {
    let Some(t) = W::with(&["llvm-readobj", "obj2yaml", "llvm-dwarfdump"]) else { return };
    for wide in widths() {
        let target: &[&str] = if wide { &["--target=wasm64-unknown-unknown"] } else { &[] };
        let debug = [&["-g"], target].concat();
        let a = t.obj(
            "retained_a",
            "extern int twice(int); int data=21; int zero[32]; int *ptr=&data; int result(void){return twice(*ptr)+zero[7];}",
            &debug,
        );
        let b = t.obj("retained_b", "int twice(int n){return n*2;}", &debug);
        for linker in LINKERS {
            for flags in STRIP {
                let out = t.link(
                    &[&a, &b],
                    &[&["--export=result", "--emit-relocs"], wide_flag(wide), flags].concat(),
                    linker,
                );
                assert_eq!(execute(&out, "e.result()"), 42);
                let probe = run_command(Command::new("llvm-readobj").args(["--relocations", "--symbols", p(&out)]));
                if linker == LLD && wide && !flags.is_empty() && !probe.ok() {
                    // The reference retains invalid compressed memory64 offsets.
                    assert!(probe.stderr.contains("invalid relocation offset"), "{}", probe.stderr);
                    continue;
                }
                assert!(probe.ok(), "{}", probe.stderr);
                let bytes = std::fs::read(&out).unwrap();
                let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                assert!(has(b"reloc.CODE") && has(b"reloc.DATA"), "{wide} {linker:?} {flags:?}");
                assert!(probe.stdout.contains("Name: zero"));
                assert!(probe.stdout.contains("R_WASM_FUNCTION_INDEX_LEB"));
                if flags.is_empty() {
                    assert!(has(b"reloc..debug_info"), "{wide} {linker:?}");
                    assert!(tool("llvm-dwarfdump", &["--verify", p(&out)]).stdout.contains("No errors."));
                    // LLVM validates symbol and relocation coordinates while reading.
                    tool("obj2yaml", &[p(&out)]);
                }
            }
        }
        let pic = t.obj(
            "retained_pic",
            "int value=21; int *p=&value; int result(void){return *p*2;}",
            &[&["-fPIC"], wide_target(wide)].concat(),
        );
        for linker in LINKERS {
            let out =
                t.link(&[&pic], &[&["--shared", "--export-all", "--emit-relocs"], wide_flag(wide)].concat(), linker);
            readobj(&out);
            tool("obj2yaml", &[p(&out)]);
            assert_eq!(t.shared_execute(&out, "a.result()", "{}", wide, 0), 42, "{wide} {linker:?}");
        }
    }
}

#[test]
fn partial_links_keep_data_segments_separate_unless_the_last_option_merges() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("partial_gc_data", "int unused[1024]={1}; int live=42; int result(void){return live;}", &[]);
    for linker in LINKERS {
        let mut sizes = BTreeMap::new();
        for (label, flags) in [
            ("default", &[][..]),
            ("separate", &["--no-merge-data-segments"]),
            ("merged", &["--merge-data-segments"]),
            ("last_separate", &["--merge-data-segments", "--no-merge-data-segments"]),
            ("last_merged", &["--no-merge-data-segments", "--merge-data-segments"]),
        ] {
            let partial = t.partial(&[&obj], flags, linker);
            for consumer in LINKERS {
                let out = t.link(&[&partial], &["--export=result", "--strip-all"], consumer);
                assert_eq!(execute(&out, "e.result()"), 42);
                sizes.insert((label, consumer == LLD), std::fs::metadata(&out).unwrap().len());
            }
        }
        for consumer in [false, true] {
            let size = |label| sizes[&(label, consumer)];
            assert_eq!(size("default"), size("separate"), "{linker:?} {consumer}");
            assert_eq!(size("last_separate"), size("separate"), "{linker:?} {consumer}");
            assert_eq!(size("last_merged"), size("merged"), "{linker:?} {consumer}");
            assert!(size("merged") > size("default") + 4000, "{linker:?} {consumer}");
        }
    }
}

#[test]
fn debug_strings_merge_at_higher_optimization_levels() {
    let Some(t) = W::with(&["llvm-dwarfdump"]) else { return };
    let a = t.obj("strings_debug_a", "extern int twice(int); int result(void) { return twice(21); }", &["-g"]);
    let b = t.obj("strings_debug_b", "int twice(int n) { return n*2; }", &["-g"]);
    for linker in LINKERS {
        let mut sizes = Vec::new();
        for level in ["-O0", "-O1", "-O2"] {
            let out = t.link(&[&a, &b], &["--export=result", level], linker);
            assert_eq!(execute(&out, "e.result()"), 42);
            assert!(tool("llvm-dwarfdump", &["--verify", p(&out)]).stdout.contains("No errors."));
            let dump = tool("llvm-dwarfdump", &["--debug-info", p(&out)]).stdout;
            assert!(dump.contains("twice") && dump.contains("result"), "{linker:?} {level}");
            sizes.push(std::fs::metadata(&out).unwrap().len());
        }
        assert!(sizes[1] < sizes[0], "{linker:?}: {sizes:?}");
        let partial = t.partial(&[&a, &b], &[], linker);
        for consumer in LINKERS {
            let out = t.link(&[&partial], &["--export=result"], consumer);
            assert!(tool("llvm-dwarfdump", &["--verify", p(&out)]).stdout.contains("No errors."));
            assert_eq!(execute(&out, "e.result()"), 42);
        }
    }
}
