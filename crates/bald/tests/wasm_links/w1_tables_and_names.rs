//! Element segment encodings, multiple tables, the name section and its
//! demangled display names, undefined-symbol names and exnref types.

use crate::harness::{W, argv, execute_with, function_names, leb, node};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;
use std::collections::BTreeSet;

const BALD: Linker = Linker::Bald;

fn uleb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 128 {
        out.push((value & 127) as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

#[test]
fn element_segment_object_forms() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "element_forms",
        "int twice(int x){return x*2;} int (*pointer)(int)=twice; int result(void){return pointer(21);}",
        &["-mreference-types"],
    );
    let original = std::fs::read(&obj).unwrap();
    let mut p = 8;
    let (start, end, body) = loop {
        assert!(p < original.len(), "missing element section");
        let start = p;
        let kind = original[p];
        let (size, body) = leb(&original, p + 1);
        let end = body + size as usize;
        if kind == 9 {
            break (start, end, body);
        }
        p = end;
    };
    let (count, q) = leb(&original, body);
    assert_eq!(count, 1);
    let (mode, q) = leb(&original, q);
    assert_eq!(mode, 0);
    assert_eq!(original[q], 0x41);
    let (offset, q) = leb(&original, q + 1);
    assert_eq!(original[q], 0x0b);
    let (count, mut q) = leb(&original, q + 1);
    let functions: Vec<u64> = (0..count)
        .map(|_| {
            let (index, next) = leb(&original, q);
            q = next;
            index
        })
        .collect();
    let altered = |flags: u8, body: &[u8]| {
        let path = t.path(&format!("elements{flags}.o"));
        std::fs::write(&path, [&original[..start], &[9], &uleb(body.len() as u64), body, &original[end..]].concat())
            .unwrap();
        path
    };
    for flags in 0..8u8 {
        let mut header = [uleb(1), uleb(u64::from(flags))].concat();
        if flags == 2 || flags == 6 {
            header.extend(uleb(0));
        }
        if flags & 1 == 0 {
            header.extend([&[0x41][..], &uleb(offset), &[0x0b]].concat());
        }
        if flags & 3 != 0 {
            header.push(if flags & 4 != 0 { 0x70 } else { 0 });
        }
        let mut body = [header.clone(), uleb(functions.len() as u64)].concat();
        for &index in &functions {
            body.extend(if flags & 4 != 0 { [&[0xd2][..], &uleb(index), &[0x0b]].concat() } else { uleb(index) });
        }
        let path = altered(flags, &body);
        for input in [path.clone(), t.partial(&[&path], &[], BALD)] {
            t.compare_with(&[&input], &["--export=result"], "e.result()", json!(42), "{}");
        }
        if [0, 2, 3].contains(&flags) {
            // Even discarded pointer metadata must check its final index.
            let bad = [header, uleb(2), uleb(functions[0]), uleb(0xffff_ffff)].concat();
            let path = altered(flags, &bad);
            let output = t.path("bad-elements.wasm");
            std::fs::write(&output, b"previous output").unwrap();
            let result = t.run(BALD, &argv(&[&"--no-entry", &"--export=result", &path, &"-o", &output]));
            assert!(!result.ok(), "{flags}");
            assert!(result.stderr.contains("invalid element function index"), "{}", result.stderr);
            assert_eq!(std::fs::read(&output).unwrap(), b"previous output");
        }
    }
}

/// LLVM 22's assembler sets the imported-table maximum flag but omits its
/// value, so the imported table here is unbounded; the local table still
/// exercises bounded growth.
#[test]
fn multiple_tables_and_partial_indices() {
    let Some(t) = W::new() else { return };
    let table = t.assembled(
        "tables",
        "
.tabletype imported, externref
.globl local_table
local_table:
.tabletype local_table, externref, 1, 4
.globl write_local
write_local:
.functype write_local (externref) -> ()
i32.const 0
local.get 0
table.set local_table
end_function
.globl read_local
read_local:
.functype read_local () -> (externref)
i32.const 0
table.get local_table
end_function
.globl read_imported
read_imported:
.functype read_imported () -> (externref)
i32.const 1
table.get imported
end_function
",
        &["-mreference-types"],
    );
    let caller = t.obj(
        "table_caller",
        "int plus(int x){return x+1;} int (*volatile p)(int)=plus; int indirect(void){return p(41);}",
        &["-mreference-types"],
    );
    let imports = "{env:{imported:(()=>{const t=new WebAssembly.Table({initial:2,maximum:8,element:'externref'});\
        t.set(1,'import');return t})()}}";
    let expression = "[e.indirect(),(e.write_local('local'),e.read_local()),e.read_imported(),\
        e.local_table.length,e.local_table.grow(1),e.local_table.length]";
    for producer in LINKERS {
        let partial = t.path("tables-partial.o");
        t.run_ok(producer, &argv(&[&"-r", &table, &caller, &"-o", &partial]));
        for consumer in LINKERS {
            for inputs in [vec![&table, &caller], vec![&partial]] {
                let flags = ["--allow-undefined", "--export-dynamic", "--export=indirect", "--export-table"];
                let out = t.link(&inputs, &flags, consumer);
                assert_eq!(
                    execute_with(&out, expression, imports),
                    json!([42, "local", "import", 1, 1, 2]),
                    "{producer:?} {consumer:?}"
                );
            }
        }
    }
}

/// Differently typed table imports with the same field remain separate.
#[test]
fn multiple_table_import_types() {
    let Some(t) = W::new() else { return };
    let obj = t.assembled(
        "table_imports",
        "
.tabletype t1, funcref
.import_name t1, t
.globl t1
.tabletype t2, funcref
.import_name t2, t
.globl t2
.tabletype t3, externref
.import_name t3, t
.globl t3
.globl get
get:
.functype get () -> ()
i32.const 0
table.get t1
drop
i32.const 0
table.get t2
drop
i32.const 0
table.get t3
drop
end_function
",
        &["-mreference-types"],
    );
    let js = "const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
        console.log(WebAssembly.Module.imports(m).filter(i=>i.kind==='table').length)";
    for linker in LINKERS {
        let out = t.link(&[&obj], &["--allow-undefined", "--export=get"], linker);
        assert_eq!(node(&[], js, &[&out]).trim(), "2", "{linker:?}");
    }
}

#[test]
fn module_global_data_names_and_demangling() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "names_cpp",
        "int storage=42; int foo(int x){volatile int a[2]={x,storage}; return a[0]+a[1];}",
        &["--driver-mode=g++"],
    );
    let expression = "(()=>{
        const b=new Uint8Array(WebAssembly.Module.customSections(m,'name')[0]);let p=0;
        const u=()=>{let n=0,s=0,v;do{v=b[p++];n|=(v&127)<<s;s+=7}while(v&128);return n};
        const str=()=>{const n=u(),v=new TextDecoder().decode(b.slice(p,p+n));p+=n;return v};
        const names={};while(p<b.length){const kind=u(),size=u(),end=p+size;
          if(kind===0)names[kind]=str();else{const n=u();names[kind]=[];for(let i=0;i<n;i++){u();names[kind].push(str())}}
          p=end;
        }
        return [e._Z3fooi(0),names[0],names[1].includes(EXPECTED),names[7].includes('__stack_pointer'),names[9].some(n=>n.startsWith('.data'))];
    })()";
    for linker in LINKERS {
        for partial in [false, true] {
            let input = if partial { t.partial(&[&obj], &[], BALD) } else { obj.clone() };
            for (flags, expected) in [(&[][..], "foo(int)"), (&["--no-demangle"], "_Z3fooi")] {
                let expected = if partial { "foo(int)" } else { expected };
                let all = [&["--export=_Z3fooi", "--soname=example-module"][..], flags].concat();
                let out = t.link(&[&input], &all, linker);
                let expression = expression.replace("EXPECTED", &format!("'{expected}'"));
                assert_eq!(
                    execute_with(&out, &expression, "{}"),
                    json!([42, "example-module", true, true, true]),
                    "{linker:?} {partial} {flags:?}"
                );
            }
        }
        for (strip, count) in [("--strip-debug", 1), ("--strip-all", 0)] {
            let out = t.link(&[&obj], &["--export=_Z3fooi", strip], linker);
            assert_eq!(execute_with(&out, "WebAssembly.Module.customSections(m,'name').length", "{}"), json!(count));
        }
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Like wasm-ld, only `_Z` names are demangled: `f` and `St` are also
/// Itanium type codes, not `float` and `std`. An imported function is named
/// after its symbol rather than its import name, and the `main` that takes
/// arguments is shown as `main` even with `--no-demangle`.
#[test]
fn display_names_demangle_only_mangled_symbols() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "display_names",
        "
__attribute__((import_module(\"m\"), import_name(\"realname\"))) int alias(int);
__attribute__((noinline)) int i(int x) { return x + 1; }
__attribute__((noinline)) int f(int x) { return x * 3; }
__attribute__((noinline)) int Pc(int x) { return x * 5; }
__attribute__((noinline)) int St(int x) { return x * 7; }
int main(int argc, char **argv) { return i(argc) + f(2) + Pc(3) + St(4) + alias(argc); }",
        &[],
    );
    let expected = set(&["alias", "i", "f", "Pc", "St", "main"]);
    for flags in [&[][..], &["--no-demangle"]] {
        let names = LINKERS.map(|linker| {
            let map_file = t.path("display-names.map");
            let map_flag = format!("--Map={}", map_file.display());
            let out = t.link(&[&obj], &[&["--export=__main_argc_argv", &map_flag][..], flags].concat(), linker);
            let names = function_names(&out);
            assert_eq!(names.values().cloned().collect::<BTreeSet<_>>(), expected, "{linker:?} {flags:?}");
            let text = std::fs::read_to_string(&map_file).unwrap();
            // The input-body row keeps its object symbol spelling; the
            // following display row and the name section show `main`.
            let bodies: BTreeSet<String> = text
                .lines()
                .filter_map(|l| {
                    let inner = l.strip_suffix(')')?;
                    let (_, name) = inner.rsplit_once(":(")?;
                    (!name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_')).then(|| name.to_owned())
                })
                .collect();
            assert_eq!(bodies, set(&["i", "f", "Pc", "St", "__main_argc_argv"]), "{linker:?} {flags:?}");
            let symbols: BTreeSet<String> = text.lines().filter_map(map_symbol_row).collect();
            assert_eq!(symbols, set(&["i", "f", "Pc", "St", "main"]), "{linker:?} {flags:?}");
            names
        });
        assert_eq!(names[0], names[1], "{flags:?}");
    }
}

/// The name of a map symbol row: whitespace, `-`, a hexadecimal address
/// and size, twelve or more spaces, then a word.
fn map_symbol_row(line: &str) -> Option<String> {
    let rest = line.strip_prefix(char::is_whitespace)?.trim_start().strip_prefix('-')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let [address, size, name] = fields[..] else { return None };
    let hex = |s: &str| s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
    let gap = rest.rfind(name).map(|at| rest[..at].len() - rest[..at].trim_end().len())?;
    (hex(address) && hex(size) && gap >= 12 && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .then(|| name.to_owned())
}

#[test]
fn llvm_cpp_display_names_and_undefined_diagnostics() {
    let Some(t) = W::new() else { return };
    let symbols = [
        "_ZN3BoxIS_IiEE1fEv",
        "_ZTH1x",
        "_ZTW1x",
        "_ZZ1fvENKUlvE_clEv",
        "_ZZ1fvENKUlvE0_clEv",
        "_ZZ1fvEUt_",
        "_ZTT1D",
        "_ZTC1D0_1B",
        "_ZTv0_n12_N1D1fEv",
        "_ZThn8_N1D1fEv",
        "_Z1fv.cold",
        "_Z1fDv4_i",
    ];
    let declarations: String =
        symbols.iter().enumerate().map(|(i, s)| format!("void f{i}(void) __asm__(\"{s}\");")).collect();
    let definitions: String = (0..symbols.len()).map(|i| format!("void f{i}(void){{}}")).collect();
    let definitions = t.obj("llvm_names", &format!("{declarations}{definitions}"), &[]);
    let calls: String = (0..symbols.len()).map(|i| format!("f{i}();")).collect();
    let undefined = t.obj("llvm_missing", &format!("{declarations}void result(void){{{calls}}}"), &[]);
    for flags in [&[][..], &["--no-demangle"]] {
        let results = [Linker::Lld, BALD].map(|linker| {
            let out = t.link(&[&definitions], &[&["--no-gc-sections"][..], flags].concat(), linker);
            let mut names: Vec<String> =
                function_names(&out).into_values().filter(|n| n != "__wasm_call_ctors").collect();
            names.sort();
            let mut args = argv(&[&"--no-entry", &"--export=result"]);
            args.extend(flags.iter().map(Into::into));
            args.extend(argv(&[&undefined, &"-o", &t.path("llvm_missing.wasm")]));
            let result = t.run(linker, &args);
            assert!(!result.ok());
            let mut errors: Vec<String> = result
                .stderr
                .lines()
                .filter_map(|l| l.split_once("undefined symbol: ").map(|(_, n)| n.to_owned()))
                .collect();
            errors.sort();
            (names, errors)
        });
        assert_eq!(results[0].0, results[1].0, "{flags:?}");
        assert_eq!(results[0].1, results[1].1, "{flags:?}");
        assert_eq!(results[1].0.len(), symbols.len());
        assert_eq!(results[1].1.len(), symbols.len());
    }
}

#[test]
fn undefined_display_names_and_wrapped_imports() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "undefined_names",
        "int missing(void) __asm__(\"_Z7missingv\"); int result(void){return missing();}",
        &[],
    );
    let wrapped = t.obj(
        "undefined_wrapped",
        "int __real_ext(void); int ext(void); int result(void){return __real_ext()+ext();} int __wrap_ext(void){return 1;}",
        &[],
    );
    for (obj, extra, name) in [(&obj, &[][..], "missing()"), (&wrapped, &["--wrap=ext"], "ext")] {
        for flags in [&[][..], &["--no-demangle"], &["--warn-unresolved-symbols"]] {
            let expected = if flags == ["--no-demangle"] && extra.is_empty() { "_Z7missingv" } else { name };
            for linker in LINKERS {
                let mut args = argv(&[&"--no-entry", &"--export=result"]);
                args.extend(extra.iter().chain(flags).map(Into::into));
                args.extend(argv(&[obj, &"-o", &t.path("undefined.wasm")]));
                let result = t.run(linker, &args);
                assert!(
                    result.stderr.contains(&format!("undefined symbol: {expected}")),
                    "{linker:?} {flags:?}: {}",
                    result.stderr
                );
            }
        }
        let names = LINKERS.map(|linker| {
            function_names(&t.link(&[obj], &[&["--export=result", "--allow-undefined"][..], extra].concat(), linker))
        });
        assert_eq!(names[0], names[1]);
    }
}

/// Bald's mandatory output validation checks both final links of this
/// exnref fixture, which older engines cannot run.
#[test]
fn exception_reference_function_type() {
    let Some(t) = W::new() else { return };
    let section = |kind: u8, body: &[u8]| [&[kind, body.len() as u8][..], body].concat();
    let string = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
    let sym = [&[1, 0, 4, 0][..], &string("identity")].concat();
    let obj = t.path("exnref.o");
    let linking = [string("linking"), vec![2, 8, sym.len() as u8], sym].concat();
    std::fs::write(
        &obj,
        [
            &b"\0asm\x01\0\0\0"[..],
            &section(1, &[1, 0x60, 1, 0x69, 1, 0x69]),
            &section(3, &[1, 0]),
            &section(10, &[1, 4, 0, 0x20, 0, 0x0b]),
            &section(0, &linking),
        ]
        .concat(),
    )
    .unwrap();
    for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
        let out = t.link(&[&input], &["--export=identity"], BALD);
        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.windows(5).any(|w| w == [0x60, 1, 0x69, 1, 0x69]));
    }
}
