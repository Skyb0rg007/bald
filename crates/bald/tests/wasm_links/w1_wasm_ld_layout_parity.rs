//! Data layout, archive load order, table slots, memory initialization
//! and export sets that match wasm-ld's.

use crate::harness::{
    W, argv, constant, data_layout, execute_with, function_names, leb, lto_adapter, node_json, skip_import, tool,
    wasm_sections,
};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const BALD: Linker = Linker::Bald;

/// As in current wasm-ld, `__rodata_start` and `__rodata_end` bound the
/// .rodata segments, constants and strings but not writable data, and are
/// both 0 without any; a shared library does not define them.
#[test]
fn rodata_bounds_cover_read_only_data() {
    let Some(t) = W::new() else { return };
    let bounds = "extern const char __rodata_start, __rodata_end; \
        unsigned long start(void){return (unsigned long)&__rodata_start;} \
        unsigned long end(void){return (unsigned long)&__rodata_end;} ";
    let full = t.obj(
        "rodata_full",
        &format!(
            "{bounds}const int table[5]={{1,2,3,4,5}}; int data=3; const char *s=\"hello\";\
             const int *t(void){{return table;}} int *d(void){{return &data;}} const char *str(void){{return s;}}"
        ),
        &[],
    );
    let other = t.obj("rodata_other", "const short other[3]={7,8,9}; const short *o(void){return other;}", &[]);
    let empty = t.obj("rodata_empty", &format!("{bounds}int data=3; int *d(void){{return &data;}}"), &[]);
    let exports = ["--export=start", "--export=end", "--export=d"];
    for flags in [&[][..], &["--no-merge-data-segments"], &["--no-stack-first"]] {
        for linker in LINKERS {
            let all = [&exports[..], &["--export=t", "--export=str", "--export=o"], flags].concat();
            let out = t.link(&[&full, &other], &all, linker);
            let values: Vec<i64> = execute_with(&out, "[e.start(), e.end(), e.t(), e.str(), e.o(), e.d()]", "{}")
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_i64().unwrap())
                .collect();
            let (start, end) = (values[0], values[1]);
            assert!(start < end, "{flags:?} {linker:?}");
            for &address in &values[2..5] {
                assert!(start <= address && address < end, "{flags:?} {linker:?} {address}");
            }
            assert!(!(start <= values[5] && values[5] < end), "{flags:?} {linker:?}");
            let out = t.link(&[&empty], &[&exports[..], flags].concat(), linker);
            assert_eq!(execute_with(&out, "[e.start(), e.end()]", "{}"), json!([0, 0]), "{flags:?} {linker:?}");
        }
    }
    let shared = t.obj("rodata_shared", bounds, &["-fPIC"]);
    for linker in LINKERS {
        let p = t.run(
            linker,
            &argv(&[
                &"--no-entry",
                &"--shared",
                &"--export=start",
                &"--export=end",
                &shared,
                &"-o",
                &t.path("rodata.wasm"),
            ]),
        );
        assert!(p.stderr.contains("undefined symbol: __rodata_start"), "{linker:?}: {}", p.stderr);
    }
}

const LAYOUT_NAMES: [&str; 23] = [
    "c_data", "a_c", "a_bss", "a_ro", "a_data", "a_tls", "a_tbss", "a_item", "a_str", "a_dup", "b_bss", "b_ro",
    "b_data", "b_tls", "b_tbss", "b_item", "b_str", "b_dup", "b_more", "b_late", "c_ro", "c_bss", "c_tls",
];

/// `(segment, offset, name)` of the `[abc]_` data symbols llvm-readobj
/// lists in a partial output.
fn partial_segments(dump: &str) -> Vec<(u64, u64, String)> {
    let mut result = Vec::new();
    let lines: Vec<&str> = dump.lines().map(str::trim).collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(name) = line.strip_prefix("Name: ") else { continue };
        let ours = name.len() > 2 && b"abc".contains(&name.as_bytes()[0]) && name.as_bytes()[1] == b'_';
        if !ours || !lines.get(i + 1).is_some_and(|l| l.starts_with("Type: DATA")) {
            continue;
        }
        let symbol: Vec<&str> = lines[i + 2..].iter().copied().take_while(|l| !l.starts_with("Name: ")).collect();
        let field = |key: &str| {
            let value = symbol.iter().find_map(|l| l.strip_prefix(key))?;
            u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
        };
        let (Some(segment), Some(offset)) = (field("Segment: "), field("Offset: ")) else { continue };
        result.push((segment, offset, name.to_owned()));
    }
    result.sort();
    result
}

/// Current wasm-ld places read-only data, data, other names, TLS and BSS,
/// each output segment where its first chunk appears in input order, its
/// chunks in input order and its start at its largest alignment. Merged
/// strings take the place of the first string chunk of their segment.
#[test]
fn data_layout_matches_wasm_ld() {
    let Some(t) = W::with(&["llvm-readobj"]) else { return };
    let sources = [
        (
            "a",
            "extern int c_data; int *a_c=&c_data; char a_bss[3]; const char a_ro[]=\"hello\"; int a_data=5;\
             _Thread_local int a_tls=7; _Thread_local int a_tbss;\
             __attribute__((section(\"items\"))) int a_item=9; const char *a_str=\"string-a\";\
             const char *a_dup=\"shared\"; const char *a_item_str(void){return \"item\";}",
        ),
        (
            "b",
            "_Alignas(16) char b_bss[5]; _Alignas(32) const char b_ro[]=\"w\"; char b_data=1;\
             _Thread_local char b_tls=3; _Thread_local _Alignas(8) long long b_tbss;\
             __attribute__((section(\"items\"))) int b_item=10; const char *b_str=\"string-b\";\
             const char *b_dup=\"shared\"; const char *b_more=\"more\"; char b_late=2;",
        ),
        ("c", "int c_data=4; const int c_ro=6; char c_bss[7]; _Thread_local int c_tls=8;"),
    ];
    let exports: Vec<String> = LAYOUT_NAMES.iter().map(|n| format!("--export={n}")).collect();
    for pic in [false, true] {
        let mut flags = vec!["-matomics", "-mbulk-memory"];
        if pic {
            flags.push("-fPIC");
        }
        let suffix = if pic { "_pic" } else { "" };
        let objects: Vec<PathBuf> =
            sources.iter().map(|(key, source)| t.obj(&format!("layout_{key}{suffix}"), source, &flags)).collect();
        let archive = t.ar("rcs", &format!("layout{suffix}.a"), &objects[2..]);
        let inputs = [objects[0].clone(), objects[1].clone(), archive];
        let shared = ["--shared-memory", "--max-memory=1048576"];
        let modes: Vec<Vec<&str>> = if pic {
            vec![[&["--pie"][..], &shared, &["--export=__data_end"]].concat(), [&["--shared"][..], &shared].concat()]
        } else {
            vec![
                vec!["--export=__data_end"],
                vec!["--no-merge-data-segments"],
                vec!["--no-stack-first", "--global-base=4100"],
                vec!["-O0"],
                vec!["--shared-memory", "--import-memory", "--max-memory=1048576"],
                [&shared[..], &["--export=__data_end"]].concat(),
            ]
        };
        for mode in modes {
            let all: Vec<&str> = exports.iter().map(String::as_str).chain(mode.iter().copied()).collect();
            let layouts = LINKERS.map(|linker| data_layout(&t.link(&inputs, &all, linker)));
            assert_eq!(layouts[0], layouts[1], "{mode:?}");
            for name in LAYOUT_NAMES {
                assert!(layouts[0].0.contains_key(name), "{name} {mode:?}");
            }
        }
        // Partial output orders its segments the same way.
        let segments = LINKERS.map(|linker| {
            partial_segments(
                &tool("llvm-readobj", &argv(&[&"--symbols", &t.partial(&inputs[..2], &[], linker)])).stdout,
            )
        });
        assert_eq!(segments[0], segments[1], "{pic}");
        assert_eq!(segments[0].len(), LAYOUT_NAMES.iter().filter(|n| !n.starts_with("c_")).count(), "{pic}");
    }
}

/// wasm-ld processes the inputs in one pass: a strong reference to a name
/// an offered archive member (or `--start-lib` file) provides extracts it at
/// once, and an extracted member is listed, after its own extractions,
/// before the file that needed it. `-u`, `--export` (in its string set's
/// order), wrapping and bitcode references extract too. Functions and data
/// follow that object order.
#[test]
fn archive_members_load_where_wasm_ld_loads_them() {
    let Some(t) = W::new() else { return };
    let obj = |name: &str, source: &str, flags: &[&str]| t.obj(&format!("order_{name}"), source, flags);
    let archive = |name: &str, members: &[&PathBuf]| {
        t.ar("rcs", &format!("order_{name}.a"), &members.iter().map(|m| (*m).clone()).collect::<Vec<_>>())
    };
    let a =
        obj("a", "extern int c_data; int c_fn(void); int a_data=1; int a_fn(void){return c_fn()+c_data+a_data;}", &[]);
    let c = obj("c", "int d_fn(void); int c_data=4; int c_fn(void){return c_data+d_fn();}", &[]);
    let d = obj("d", "int d_data=9; int d_fn(void){return d_data;}", &[]);
    let b = obj("b", "int b_data=2; int b_fn(void){return b_data;}", &[]);
    let e = obj("e", "int e_data=5; int e_fn(void){return e_data;}", &[]);
    let f = obj("f", "int e_fn(void); int f_data=6; int f_fn(void){return e_fn()+f_data;}", &[]);
    let exported: Vec<PathBuf> = (0..12)
        .map(|i| obj(&format!("x{i}"), &format!("int x{i}_data={i}; int x{i}(void){{return x{i}_data;}}"), &[]))
        .collect();
    let wrap = obj("wrap", "int __real_c_fn(void); int __wrap_c_fn(void){return __real_c_fn()+1;}", &[]);
    let bitcode = obj("bitcode", "int c_fn(void); int bitcode_fn(void){return c_fn();}", &["-flto"]);
    let all = || vec![OsString::from("--export-all")];
    let mut x_members = vec![&c, &d];
    x_members.extend(exported.iter());
    let mut cases: Vec<(Vec<OsString>, Vec<PathBuf>)> = vec![
        (all(), vec![a.clone(), archive("dc", &[&d, &c]), b.clone()]),
        (all(), vec![a.clone(), archive("cd", &[&c, &d]), b.clone()]),
        (all(), vec![archive("cd2", &[&c, &d]), a.clone(), b.clone()]),
        (all(), vec![a.clone(), archive("c", &[&c]), b.clone(), archive("d", &[&d])]),
        ([all(), argv(&[&"--start-lib", &c, &d, &"--end-lib"])].concat(), vec![a.clone(), b.clone()]),
        (argv(&[&"-u", &"f_fn", &"-u", &"e_fn", &"--export-all"]), vec![a.clone(), archive("efcd", &[&e, &f, &c, &d])]),
        (
            (0..12).map(|i| OsString::from(format!("--export=x{i}"))).collect(),
            vec![a.clone(), archive("x", &x_members)],
        ),
        (argv(&[&"--export=a_fn", &"--wrap=c_fn"]), vec![a.clone(), archive("wrap", &[&c, &d, &wrap])]),
    ];
    let adapter = lto_adapter();
    if adapter.is_none() {
        eprintln!("skipping the bitcode case: the native LTO adapter is not built");
    }
    if adapter.is_some() {
        cases.push((all(), vec![bitcode, archive("lto", &[&c, &d]), b.clone()]));
    }
    for (flags, inputs) in cases {
        let results = LINKERS.map(|linker| {
            let out = if linker == Linker::Lld { "lld.wasm" } else { "bald.wasm" };
            let out = t.path(out);
            let mut args = argv(&[&"--no-entry"]);
            args.extend(flags.iter().cloned());
            if linker == BALD && inputs.iter().any(|i| i.to_string_lossy().contains("order_bitcode")) {
                args.push(format!("--lto-adapter={}", adapter.as_ref().unwrap().display()).into());
            }
            args.extend(inputs.iter().map(OsString::from));
            args.extend(argv(&[&"-o", &out]));
            t.run_ok(linker, &args);
            let names = function_names(&out);
            let functions: Vec<String> =
                names.values().filter(|n| !n.starts_with("__wasm") && !n.starts_with("undefined")).cloned().collect();
            (functions, data_layout(&out))
        });
        assert_eq!(results[0], results[1], "{flags:?} {inputs:?}");
    }
}

/// wasm-ld gives table slots in the order relocations first reference the
/// functions, walking each object's functions, then its data.
#[test]
fn table_slots_follow_first_reference_as_in_wasm_ld() {
    let Some(t) = W::new() else { return };
    let a = t.obj(
        "slots_a",
        "int fb1(void); int fb2(void); int fa2(void);\
         int (*code_pointer(void))(void){return fb2;}\
         int (*table[])(void)={fb1,fa2,fb2};\
         int fa2(void){return 2;}",
        &[],
    );
    let b = t.obj("slots_b", "int fb1(void){return 3;} int fb2(void){return 4;}int (*late[])(void)={fb1};", &[]);
    let c = t.obj("slots_c", "int fc(void){return 5;} int (*c_table[])(void)={fc,fc};", &[]);
    for inputs in [[&a, &b, &c], [&c, &b, &a]] {
        let results = LINKERS.map(|linker| {
            let out = t.link(&inputs, &["--export-all"], linker);
            (data_layout(&out), execute_with(&out, "[e.code_pointer(), e.__indirect_function_table.length]", "{}"))
        });
        assert_eq!(results[0], results[1], "{inputs:?}");
    }
}

/// `(flags, address, bytes)` of each data segment.
fn segments(path: &Path) -> Vec<(u64, Option<i64>, Vec<u8>)> {
    let data = std::fs::read(path).unwrap();
    let mut result = Vec::new();
    for (kind, payload) in wasm_sections(&data) {
        if kind != 11 {
            continue;
        }
        let (count, mut pos) = leb(payload, 0);
        for _ in 0..count {
            let (flags, mut next) = leb(payload, pos);
            let mut address = None;
            if flags != 1 {
                if flags == 2 {
                    next = leb(payload, next).1;
                }
                let (value, after) = constant(payload, next);
                address = Some(value);
                next = after;
            }
            let (length, next) = leb(payload, next);
            let end = next + length as usize;
            result.push((flags, address, payload[next..end].to_vec()));
            pos = end;
        }
    }
    result
}

/// wasm-ld leaves only BSS out of the data section: zero-initialized TLS
/// stays in the one .tdata segment that each thread copies.
#[test]
fn tls_zeros_stay_in_the_tls_segment_as_in_wasm_ld() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "tls_zeros",
        "_Thread_local int first=7; _Thread_local int zero; _Thread_local char last=3;\
         _Thread_local long long wide; int value=5; char zeros[3];\
         int get(void){return first+zero+last+wide+value+zeros[1];}",
        &["-matomics", "-mbulk-memory"],
    );
    for flags in [
        &[][..],
        &["--import-memory"],
        &["--shared-memory", "--max-memory=131072"],
        &["--shared-memory", "--import-memory", "--max-memory=131072"],
    ] {
        let flags = [&["--export=get"][..], flags].concat();
        let outs = LINKERS.map(|linker| t.link(&[&obj], &flags, linker));
        assert_eq!(segments(&outs[0]), segments(&outs[1]), "{flags:?}");
        if !flags.contains(&"--import-memory") {
            assert_eq!(execute_with(&outs[0], "e.get()", "{}"), json!(15), "{flags:?}");
        }
    }
}

/// Sorted export names, and the start function by its export name (or
/// whether there is one).
fn init_summary(path: &Path) -> (Vec<String>, Value) {
    let data = std::fs::read(path).unwrap();
    let (mut exports, mut start) = (Vec::new(), None);
    for (kind, payload) in wasm_sections(&data) {
        let (count, mut pos) = leb(payload, 0);
        match kind {
            2 => {
                for _ in 0..count {
                    pos = skip_import(payload, pos).1;
                }
            }
            7 => {
                for _ in 0..count {
                    let (length, next) = leb(payload, pos);
                    let length = length as usize;
                    let name = String::from_utf8(payload[next..next + length].to_vec()).unwrap();
                    let export = payload[next + length];
                    let (index, next) = leb(payload, next + length + 1);
                    exports.push((name, export, index));
                    pos = next;
                }
            }
            8 => start = Some(count),
            _ => {}
        }
    }
    let start = match start {
        None => json!(false),
        Some(index) => exports
            .iter()
            .find(|(_, kind, i)| *kind == 0 && *i == index)
            .map_or(json!(true), |(name, _, _)| json!(name)),
    };
    let mut names: Vec<String> = exports.into_iter().map(|(n, _, _)| n).collect();
    names.sort();
    (names, start)
}

/// wasm-ld creates `__wasm_init_memory`, and with shared memory
/// `__wasm_init_memory_flag`, only when some segment needs passive
/// initialization: any data, BSS or TLS in shared memory, BSS in imported
/// memory. With `__wasm_apply_global_relocs` too, `__wasm_start` calls both.
/// `--export-all` exports them.
#[test]
fn memory_initialization_functions_match_wasm_ld() {
    let Some(t) = W::new() else { return };
    let sources = [
        ("none", "int get(void){return 42;}"),
        ("data", "int value=41; int get(void){return ++value;}"),
        ("bss", "int zeros[4]; int get(void){return zeros[1]+42;}"),
        ("tls", "_Thread_local int t=42; int get(void){return t;}"),
        ("tbss", "_Thread_local int t; int get(void){return t+42;}"),
        ("got", "int value=42; int *address(void){return &value;} int get(void){return *address();}"),
        ("nogot", "extern int other; int *address(void){return &other;} int get(void){return 42;}"),
    ];
    let shared = ["--shared-memory", "--max-memory=1048576"];
    let js = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({initial:16,maximum:16,shared:true});
const first=new WebAssembly.Instance(m,{env:{memory}}).exports;
const second=new WebAssembly.Instance(m,{env:{memory}}).exports;
second.__wasm_init_tls(900000);
console.log(JSON.stringify([first.get(),second.get()]));";
    for (key, source) in sources {
        let pic = key == "got" || key == "nogot";
        let mut flags = vec!["-matomics", "-mbulk-memory"];
        if pic {
            flags.extend(["-fPIC", "-fvisibility=default"]);
        }
        let obj = t.obj(&format!("init_{key}"), source, &flags);
        let modes: Vec<Vec<&str>> = if pic {
            let mut mode = [&["--pie", "--export-all", "--export=get"][..], &shared].concat();
            if key == "nogot" {
                mode.push("--allow-undefined");
            }
            vec![mode]
        } else {
            vec![
                [&["--export-all"][..], &shared].concat(),
                [&["--export-all", "--import-memory"][..], &shared].concat(),
                vec!["--export-all", "--import-memory"],
                [&["--export=get"][..], &shared].concat(),
            ]
        };
        for mode in modes {
            let outs = LINKERS.map(|linker| t.link(&[&obj], &mode, linker));
            assert_eq!(init_summary(&outs[0]), init_summary(&outs[1]), "{key} {mode:?}");
            assert_eq!(data_layout(&outs[0]).0, data_layout(&outs[1]).0, "{key} {mode:?}");
            if !mode.contains(&"--shared-memory") || !mode.contains(&"--import-memory") {
                continue;
            }
            // A second instance sharing the memory, as another thread
            // would, finds it initialized, and sets up its own TLS.
            let expected = if key == "data" { json!([42, 43]) } else { json!([42, 42]) };
            for out in &outs {
                assert_eq!(node_json(&[], js, &[out]), expected, "{key} {mode:?} {out:?}");
            }
        }
    }
}

/// An object, link flags, and exports that must and must not appear.
type ExportAllCase<'a> = (&'a PathBuf, &'a [&'a str], Vec<&'a str>, Vec<&'a str>);

const SORTED_EXPORTS: &str = "console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(\
    require('fs').readFileSync(process.argv[1]))).map(e=>e.name+':'+e.kind).sort()))";

/// `--export-all` exports what current wasm-ld defines: `__wasm_call_ctors`,
/// `__dso_handle`, `__wasm_first_page_end` and an immutable `__tls_base`
/// everywhere; for non-PIC output also the table it defines, the stack
/// pointer and `__memory_base` and `__table_base`; a PIE exports
/// `__data_end`, the `__rodata_*` bounds and `__wasm_apply_global_relocs`
/// too, a shared library none of them. Every link exports the bounds of a
/// section with a C identifier name. Without the mutable-globals feature it
/// leaves out every mutable global it makes, the shared-memory `__tls_base`
/// among them.
#[test]
fn export_all_exports_what_wasm_ld_defines() {
    let Some(t) = W::new() else { return };
    let src = "__attribute__((section(\"items\"))) int item=1; int counter=3; static int helper(int x){return x*2;} \
        int (*fptr)(int)=helper; extern int ext_data; int ext_fn(int); int get(void){return counter+fptr(counter);} \
        int call_ext(int x){return ext_fn(x)+ext_data;}";
    let plain = t.obj("export_all_plain", src, &[]);
    let pic = t.obj("export_all_pic", src, &["-fPIC", "-fvisibility=default"]);
    let threads = t.obj("export_all_threads", src, &["-mcpu=mvp", "-matomics", "-mbulk-memory"]);
    let common = [
        "__wasm_call_ctors:function",
        "__dso_handle:global",
        "__wasm_first_page_end:global",
        "__tls_base:global",
        "__start_items:global",
        "__stop_items:global",
    ];
    let with =
        |extra: &[&'static str]| -> Vec<&'static str> { common.iter().copied().chain(extra.iter().copied()).collect() };
    let cases: [ExportAllCase; 5] = [
        (
            &plain,
            &[],
            with(&[
                "__indirect_function_table:table",
                "__memory_base:global",
                "__table_base:global",
                "__stack_pointer:global",
                "__rodata_end:global",
            ]),
            vec![],
        ),
        (
            &plain,
            &["--import-table"],
            with(&["__memory_base:global", "__table_base:global"]),
            vec!["__indirect_function_table:table"],
        ),
        (
            &pic,
            &["--pie"],
            with(&["__data_end:global", "__rodata_start:global", "__wasm_apply_global_relocs:function"]),
            vec!["__memory_base:global", "__stack_pointer:global"],
        ),
        (&pic, &["--shared"], with(&[]), vec!["__data_end:global", "__rodata_start:global", "__memory_base:global"]),
        (
            &threads,
            &["--shared-memory"],
            common.iter().copied().filter(|n| *n != "__tls_base:global").chain(["__tls_size:global"]).collect(),
            vec!["__tls_base:global", "__stack_pointer:global"],
        ),
    ];
    for (obj, flags, present, absent) in cases {
        let all = [&["--export-all", "--allow-undefined"][..], flags].concat();
        let names = LINKERS.map(|linker| node_json(&[], SORTED_EXPORTS, &[t.link(&[obj], &all, linker)]));
        let bald: Vec<&str> = names[0].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        for name in present {
            assert!(bald.contains(&name), "{name} {flags:?}");
        }
        for name in absent {
            assert!(!bald.contains(&name), "{name} {flags:?}");
        }
        assert_eq!(names[0], names[1], "{flags:?}");
    }
}

/// Export order also determines the indices of globals made for data
/// addresses. Check input order, optional symbols and the table.
#[test]
fn exports_follow_wasm_ld_symbol_order() {
    let Some(t) = W::new() else { return };
    let source = "typedef int (*fp)(int); int inc(int x){return x+1;} \
        fp table[] = {inc}; int counter = 3; extern int other(int); \
        int run(int x){return table[0](x)+counter+other(x);}";
    for pic in [false, true] {
        let flags: &[&str] = if pic { &["-fPIC", "-fvisibility=default"] } else { &[] };
        let a = t.obj("export_order_a", source, flags);
        let b = t.obj("export_order_b", "int other(int x){return x*2;}", flags);
        let modes: Vec<&[&str]> = if pic {
            vec![
                &["--shared", "--export-all"],
                &["--shared", "--export=run"],
                &["--shared", "--cooperative-threading", "--export-all"],
            ]
        } else {
            vec![
                &["--export-all"],
                &["--export=run"],
                &["--export-all", "--export-table"],
                &["--export-all", "--import-table"],
            ]
        };
        for inputs in [[&a, &b], [&b, &a]] {
            for mode in &modes {
                let exports = LINKERS
                    .map(|linker| node_json(&[], crate::harness::MODULE_EXPORTS, &[t.link(&inputs, mode, linker)]));
                assert_eq!(exports[0], exports[1], "{pic} {mode:?} {inputs:?}");
            }
        }
    }
}

/// The global names of obj2yaml's name section.
fn global_names(path: &Path) -> Vec<String> {
    let yaml = tool("obj2yaml", &[path]).stdout;
    let Some((_, rest)) = yaml.split_once("GlobalNames:") else { return Vec::new() };
    let names = rest.split("DataSegmentNames:").next().unwrap();
    names
        .lines()
        .filter_map(|l| l.trim().trim_start_matches("- ").strip_prefix("Name:"))
        .map(|n| n.trim().to_owned())
        .collect()
}

/// wasm-ld 23 defines a non-PIC `__memory_base` and `__table_base`, for
/// `--export-all` or an export naming them, as immutable globals after its
/// stack pointer, which its name section names, holding 0 and the table
/// base.
#[test]
fn non_pic_base_globals_are_globals_wasm_ld_names() {
    let Some(t) = W::with(&["obj2yaml"]) else { return };
    let obj = t.obj("base_globals", "int counter=3; int get(void){return counter;}", &[]);
    let js = "const i=new WebAssembly.Instance(new WebAssembly.Module(require('fs').readFileSync(process.argv[1])),{});\
        console.log(JSON.stringify(['__memory_base','__table_base'].map(n=>i.exports[n]&&i.exports[n].value)))";
    for flags in [
        &["--export-all"][..],
        &["--export-all", "--table-base=7"],
        &["--export=__memory_base"],
        &["--export-if-defined=__table_base"],
        &["--export=__table_base", "--export=__memory_base"],
    ] {
        let all = [&["--export=get"][..], flags].concat();
        let results = LINKERS.map(|linker| {
            let out = t.link(&[&obj], &all, linker);
            (global_names(&out), crate::harness::node(&[], js, &[&out]))
        });
        assert_eq!(results[0], results[1], "{flags:?}");
        let expected = if flags == ["--export-if-defined=__table_base"] { "__table_base" } else { "__memory_base" };
        assert!(results[0].0.iter().any(|n| n == expected), "{flags:?} {:?}", results[0].0);
    }
}
