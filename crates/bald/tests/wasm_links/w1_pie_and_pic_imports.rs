//! PIE entry points, GOT imports and loader-facing synthetic symbols of PIC
//! links, against wasm-ld.

use crate::harness::{
    IMPORT_DYNAMIC, MODULE_EXPORTS, MODULE_IMPORTS, W, argv, execute_flags, execute_with, memory64_descriptor,
    memory64_initial, memory64_node_flags, node, node_json, tool,
};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::json;

const BALD: Linker = Linker::Bald;

#[test]
fn pie_entry_and_local_binding() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "pie",
        "int value=20; int *p=&value; static int result;
         __attribute__((constructor)) static void init(void){value++;}
         void _start(void){result=*p+21;}
         int read_result(void){return result;}
         int *address(void){return &value;}
         int unused(void){return -1;}",
        &["-fPIC"],
    );
    for linker in LINKERS {
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            for extra in [&[][..], &["--compress-relocations", "--strip-all"]] {
                let flags = [
                    &["--pie", "--entry=_start", "--import-memory", "--export=read_result", "--export=address"][..],
                    &["--export=__wasm_call_ctors"],
                    extra,
                ]
                .concat();
                let out = t.link(&[&input], &flags, linker);
                let value = t.shared_execute(
                    &out,
                    "[a.read_result(),(a._start(),a.read_result()),b.read_result(),(b._start(),b.read_result()),\
                     a.address()>=4096,a.address()<8192,b.address()-a.address(),\"unused\" in a]",
                    "{value:1024}",
                    false,
                    0,
                );
                assert_eq!(value, json!([0, 42, 0, 42, true, true, 4096, false]), "{linker:?} {extra:?}");
                assert!(!node(&[], MODULE_IMPORTS, &[&out]).contains("GOT.mem"));
            }
        }
    }
    let out = t.path("entry.wasm");
    t.run_ok(BALD, &argv(&[&"--pie", &obj, &"-o", &out]));
    assert!(node(&[], MODULE_EXPORTS, &[&out]).contains("_start"));
    let missing = t.obj("missing", "int result(void){return 42;}", &["-fPIC"]);
    let p = t.run(BALD, &argv(&[&"--pie", &missing, &"-o", &out]));
    assert!(!p.ok());
    assert!(p.stderr.contains("_start"), "{}", p.stderr);
}

/// Like wasm-ld, PIC links import an undefined function only when code
/// calls it. As in current wasm-ld, the linker's own
/// `__wasm_apply_data_relocs` never resolves a reference, so a PIE, like a
/// shared library, takes that address from a GOT.func import too.
#[test]
fn pic_address_only_functions_use_got_imports() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "address_only",
        "__attribute__((weak)) extern void weakf(void);
         extern int called(void);
         void __wasm_apply_data_relocs(void);
         int has_weak(void){ return weakf ? 1 : 0; }
         int call(void){ return called(); }
         void *apply(void){ return (void*)__wasm_apply_data_relocs; }",
        &["-fPIC"],
    );
    let listing = "console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(\
        require('fs').readFileSync(process.argv[1]))).map(i=>i.module+'.'+i.name)))";
    for linker in LINKERS {
        for flags in [&["--pie", "--import-memory"][..], &["--shared"]] {
            let flags =
                [flags, &["--allow-undefined", "--export=has_weak", "--export=call", "--export=apply"]].concat();
            let out = t.link(&[&obj], &flags, linker);
            let imports = crate::harness::json_strings(&node_json(&[], listing, &[&out]));
            let has = |name: &str| imports.iter().any(|i| i == name);
            assert!(has("env.called"), "{linker:?}");
            assert!(has("GOT.func.weakf"), "{linker:?}");
            assert!(!has("env.weakf"), "{linker:?}");
            assert!(has("GOT.func.__wasm_apply_data_relocs"), "{linker:?} {flags:?}");
            // The loader finds neither function and leaves both slots 0.
            assert_eq!(t.shared(&out, "[b.has_weak(),b.call(),b.apply()]"), json!([0, 0, 0]), "{linker:?} {flags:?}");
        }
    }
}

/// A function taken only by address has no index of its own, so its
/// retained GOT reference names the GOT.func import, an undefined global.
/// (wasm-ld, still in 23, crashes writing this symbol table.)
#[test]
fn pic_emit_relocs_keep_got_func_references() {
    let Some(t) = W::with(&["llvm-readobj", "obj2yaml"]) else { return };
    let obj = t.obj(
        "address_only_relocs",
        "__attribute__((weak)) extern int weakf(int); int has_weak(void){ return weakf ? 1 : 0; }",
        &["-fPIC"],
    );
    let out = t.link(&[&obj], &["--shared", "--emit-relocs", "--export=has_weak"], BALD);
    let dump = tool("llvm-readobj", &argv(&[&"--relocations", &"--symbols", &out])).stdout;
    for needle in ["R_WASM_GLOBAL_INDEX_LEB weakf", "ImportModule: GOT.func", "Name: weakf"] {
        assert!(dump.contains(needle), "{needle}: {dump}");
    }
    tool("obj2yaml", &[&out]);
    assert_eq!(t.shared(&out, "b.has_weak()"), json!(0));
}

/// wasm-ld imports `__stack_pointer` only for code that uses it and
/// exports a PIE's `__wasm_call_ctors` only when asked. As in current
/// wasm-ld, `__wasm_apply_data_relocs` exists, and is exported, only when it
/// applies a relocation: not for data without addresses, nor for a non-PIC
/// import-dynamic link without dynamic data imports, nor for TLS data under
/// shared memory.
#[test]
fn synthetic_imports_and_exports_match_wasm_ld() {
    let Some(t) = W::new() else { return };
    let flat = t.obj("flat", "int value = 42; int get(void) { return value; }", &["-fPIC"]);
    let pointer = t.obj("pointer", "int value = 42; int *p = &value; int get(void) { return *p; }", &["-fPIC"]);
    let tls = t.obj(
        "tls_pointer",
        "int v; _Thread_local int *t = &v; int **get(void) { return &t; }",
        &["-fPIC", "-matomics", "-mbulk-memory"],
    );
    let imported = t.obj("imported", "extern int ext; int *p = &ext; int get(void) { return *p; }", &[]);
    let framed = t.obj(
        "framed",
        "int use(int *p) { return *p; } int get(void) { volatile int x = 42; return use((int *)&x); }",
        &["-fPIC", "-O0"],
    );
    let plain = t.obj("plain", "int value = 42; int get(void) { return value; }", &[]);
    let listing = "const m = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));\
        const names = l => l.map(i => (i.module ? i.module + '.' : '') + i.name).sort();\
        console.log(JSON.stringify([names(WebAssembly.Module.imports(m)),names(WebAssembly.Module.exports(m))]))";
    for (obj, flags) in [
        (&flat, &["--shared"][..]),
        (&framed, &["--shared", "--export=get"]),
        (&flat, &["--pie", "--import-memory", "--export=get"]),
        (&flat, &["--pie", "--import-memory", "--export=get", "--export=__wasm_call_ctors"]),
        (&plain, &["--export=get", IMPORT_DYNAMIC]),
        (&imported, &["--export=get", IMPORT_DYNAMIC]),
        (&pointer, &["--shared"]),
        (&pointer, &["--pie", "--import-memory", "--export=get"]),
        (&tls, &["--shared", "--shared-memory", "--export=get"]),
    ] {
        let seen = LINKERS.map(|linker| node_json(&[], listing, &[t.link(&[obj], flags, linker)]));
        assert_eq!(seen[0], seen[1], "{flags:?}");
    }
}

/// No `__wasm_apply_data_relocs` call: allocators can be called during
/// loading, so the PIE's local GOT is set before them.
#[test]
fn pie_local_got_initialized_before_loader_callbacks() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "got",
        "extern char __dso_handle;
         unsigned long handle(void){return (unsigned long)&__dso_handle;}
         int value=42;
         int read_value(void){return value;}
         int *address(void){return &value;}",
        &["-fPIC"],
    );
    let imports = "{env:{__memory_base:4096,__table_base:1,__stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},65536)}}";
    for linker in LINKERS {
        let out = t.link(&[&obj], &["--pie", "--export=read_value", "--export=address", "--export=handle"], linker);
        let value = execute_with(&out, "[e.read_value(),e.address(),e.memory.buffer.byteLength,e.handle()]", imports);
        assert_eq!(value, json!([42, 4096, 65536, 4096]), "{linker:?}");
    }
}

/// Exercise the loader's callbacks before data relocations or constructors.
#[test]
fn pie_imported_bss_initializes_local_got_before_loader_callbacks() {
    let Some(t) = W::new() else { return };
    for wide in [false, true] {
        let node_flags = if wide { memory64_node_flags() } else { &[] };
        let mut flags = vec!["-fPIC", "-mbulk-memory"];
        if wide {
            flags.push("--target=wasm64");
        }
        let obj = t.obj(
            "got_bss",
            "extern char __dso_handle;
             int value=42; int zeros[16];
             int read_value(void){return value+zeros[0]+zeros[15];}
             void *address(void){return &__dso_handle;}",
            &flags,
        );
        let imports = "(()=>{
            const wide=WIDE, ptr=n=>wide?BigInt(n):n;
            const memory=new WebAssembly.Memory({initial:wide?MEMORY64_INITIAL:4,...(wide?{MEMORY64_DESCRIPTOR}:{})});
            new Uint8Array(memory.buffer).fill(0x55);
            return {env:{memory,__memory_base:ptr(4096),__table_base:ptr(1),__table_base32:1,
                __stack_pointer:new WebAssembly.Global({value:wide?'i64':'i32',mutable:true},ptr(65536))}};
        })()"
            .replace("WIDE", if wide { "true" } else { "false" })
            .replace("MEMORY64_INITIAL", memory64_initial())
            .replace("MEMORY64_DESCRIPTOR", memory64_descriptor());
        for partial in [false, true] {
            let input = if partial { t.partial(&[&obj], &[], BALD) } else { obj.clone() };
            for linker in LINKERS {
                let mut flags = vec!["--pie", "--import-memory", "--export=read_value", "--export=address"];
                if wide {
                    flags.push("-mwasm64");
                }
                let out = t.link(&[&input], &flags, linker);
                let value = execute_flags(node_flags, &out, "[e.read_value(),Number(e.address())]", &imports);
                assert_eq!(value, json!([42, 4096]), "{wide} {partial} {linker:?}");
            }
        }
    }
}

/// A PIE imports the bounds wasm-ld leaves to the loader. (Current wasm-ld
/// defines `__wasm_first_page_end` in a PIE itself.)
#[test]
fn pie_imports_loader_owned_bounds_also_with_lto() {
    let Some(t) = W::new() else { return };
    for lto in [&[][..], &["-flto"]] {
        let obj = t.obj(
            "bounds",
            "extern char __heap_base[],__stack_low[],__stack_high[];
             int result(void){return (__stack_high-__stack_low)+((unsigned long)__heap_base==131072);}",
            &[&["-fPIC"][..], lto].concat(),
        );
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            let flags = [
                "--pie",
                IMPORT_DYNAMIC,
                "--import-memory",
                "--export=result",
                "--export=__wasm_call_ctors",
                "--stack-first",
                "-z",
                "stack-size=65536",
                "--initial-memory=262144",
            ];
            let out = t.link(&[&input], &flags, BALD);
            let value = t.shared_execute(
                &out,
                "[a.result(),b.result()]",
                "{__heap_base:131072,__stack_low:65536,__stack_high:65577}",
                false,
                0,
            );
            assert_eq!(value, json!([42, 42]), "{lto:?}");
        }
    }
}

#[test]
fn pie_rejects_incompatible_output_modes() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("pie_bad", "int result(void){return 42;}", &["-fPIC"]);
    for flag in ["--shared", "-r", "--shared-memory", "--global-base=1024", "--table-base=5"] {
        let p = t.run(BALD, &argv(&[&"--pie", &"--no-entry", &flag, &obj, &"-o", &t.path("bad.wasm")]));
        assert!(!p.ok(), "{flag}");
        assert!(!p.stderr.contains("panicked"), "{}", p.stderr);
    }
}
