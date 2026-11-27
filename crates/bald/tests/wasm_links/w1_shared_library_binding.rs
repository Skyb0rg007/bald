//! Shared-library runtime relocations, symbol preemption and `-Bsymbolic`,
//! weak binding, and export names and visibility through partial links,
//! against wasm-ld.

use crate::harness::{
    IMPORT_DYNAMIC, MODULE_EXPORTS, MODULE_IMPORTS, W, argv, dylink_memory_info, entry_names, execute_with,
    memory64_node_flags, node_json,
};
use bald_test_support_wasm_objects::{LINKERS, Linker};
use serde_json::{Value, json};

const BALD: Linker = Linker::Bald;
const PIC: &[&str] = &["-fPIC", "-fvisibility=default"];

#[test]
fn shared_library_runtime_relocations() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "sharedlib",
        "extern int external; extern int callback(int);
         int value=20; static volatile int local=21;
         int *p=&value; int *q=&external; int (*f)(int)=callback;
         static int twice(int x) { return x*2; }
         int (*own)(int)=twice;
         __attribute__((constructor)) static void init(void) { value++; }
         extern void __wasm_apply_data_relocs(void);
         int result(void) { __wasm_apply_data_relocs(); return *p+local+*q+f(1)+own(1); }
         void set(int n) { value=n; }",
        PIC,
    );
    for linker in LINKERS {
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            for extra in [&[][..], &["--strip-all", "--compress-relocations"], &["--no-export-dynamic"]] {
                let flags = [
                    &["--shared", IMPORT_DYNAMIC, "--export=__wasm_call_ctors", "--export=result", "--export=set"][..],
                    &["--export=__wasm_apply_data_relocs"],
                    extra,
                ]
                .concat();
                let out = t.link(&[&input], &flags, linker);
                let value = t.shared(
                    &out,
                    "[a.result(),b.result(),(a.set(7),a.result()),b.result(),(a.__wasm_apply_data_relocs(),a.result())]",
                );
                assert_eq!(value, json!([56, 56, 42, 56, 42]), "{linker:?} {extra:?}");
            }
        }
    }
}

#[test]
fn shared_library_symbol_preemption() {
    let Some(t) = W::new() else { return };
    let obj = t.obj("preempt", "int value=42; int *p=&value; int result(void){return value+*p;}", PIC);
    for linker in LINKERS {
        let out = t.link(&[&obj], &["--shared", "--export=__wasm_call_ctors", "--export=result"], linker);
        assert_eq!(t.shared_execute(&out, "[a.result(),b.result()]", "{value:1024}", false, 0), json!([20, 20]));
    }
}

#[test]
fn shared_weak_direct_calls_use_the_loader_definition() {
    let Some(t) = W::new() else { return };
    let host_obj = t.obj("weak_host", "int hook(int x){return x+100;}", &[]);
    let host = t.path("weak_host.wasm");
    std::fs::copy(t.link(&[host_obj], &["--export=hook"], Linker::Lld), &host).unwrap();
    let js = r"const fs=require('fs');
const host=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({initial:4});
const table=new WebAssembly.Table({element:'anyfunc',initial:128});table.set(1,host.hook);
const imports={env:{memory,__indirect_function_table:table,__memory_base:4096,__table_base:16,
    __stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},250000),hook:host.hook},
    'GOT.func':{hook:new WebAssembly.Global({value:'i32',mutable:true},1)}};
const e=new WebAssembly.Instance(m,imports).exports;e.__wasm_apply_data_relocs?.();
console.log(JSON.stringify([e.direct(2),e.indirect(2),e.hook?.(2)??null,
    WebAssembly.Module.imports(m).some(i=>i.module==='env'&&i.name==='hook'),e.alias(2),e.const_indirect(2)]));";
    for visibility in ["default", "hidden"] {
        let obj = t.obj(
            "weak_side",
            &format!(
                "__attribute__((weak,noinline,visibility(\"{visibility}\"))) int hook(int x){{return x+20;}} \
                 __attribute__((visibility(\"hidden\"))) int (*volatile fp)(int)=hook; \
                 int direct(int x){{return hook(x);}} int indirect(int x){{return fp(x);}} \
                 int alias(int) __attribute__((alias(\"direct\"))); \
                 int (*const frozen)(int)=hook; int const_indirect(int x){{return frozen(x);}}"
            ),
            &["-fPIC"],
        );
        for mode in [&[][..], &["-Bsymbolic"], &["--pie"]] {
            let expected = if visibility == "default" && mode != ["--pie"] {
                json!([102, 102, 22, true, 102, 102])
            } else {
                json!([22, 22, null, false, 22, 22])
            };
            for linker in [Linker::Lld, BALD] {
                let mode_flags = if mode == ["--pie"] { mode.to_vec() } else { [&["--shared"][..], mode].concat() };
                let flags = [
                    &mode_flags[..],
                    &["--export=direct", "--export=indirect", "--export=alias", "--export=const_indirect"],
                ]
                .concat();
                let out = t.link(&[&obj], &flags, linker);
                assert_eq!(node_json(&[], js, &[&out, &host]), expected, "{linker:?} {visibility} {mode:?}");
            }
        }
    }
}

#[test]
fn shared_symbolic_binding() {
    let Some(t) = W::new() else { return };
    let source = "int value=30; int *p=&value;
        int callback(int x){return x+1;} int (*f)(int)=callback;
        extern int external;
        int result(void){return *p+f(11)+external;}";
    for lto in [&[][..], &["-flto"], &["-flto=thin"]] {
        let obj = t.obj("symbolic", source, &[PIC, lto].concat());
        for input in [obj.clone(), t.partial(&[&obj], &[], BALD)] {
            for linker in LINKERS {
                for (flags, expected) in [
                    (&[][..], 42),
                    (&["-Bsymbolic"], 52),
                    (&["--Bsymbolic", "--no-export-dynamic"], 52),
                    (&["-Bsymbolic", "--strip-all", "--compress-relocations"], 52),
                ] {
                    let all =
                        [&["--shared", IMPORT_DYNAMIC, "--export=result", "--export=__wasm_call_ctors"][..], flags]
                            .concat();
                    let out = t.link(&[&input], &all, linker);
                    if !flags.is_empty() {
                        let imports = node_json(&[], MODULE_IMPORTS, &[&out]);
                        let got: Vec<&str> = imports
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter(|i| i["module"].as_str().unwrap().starts_with("GOT."))
                            .map(|i| i["name"].as_str().unwrap())
                            .collect();
                        assert!(got.contains(&"external"), "{got:?}");
                        assert!(!got.contains(&"value") && !got.contains(&"callback"), "{lto:?} {linker:?} {got:?}");
                    }
                    let value = t.shared_execute(&out, "[a.result(),b.result()]", "{value:1024}", false, 0);
                    assert_eq!(value, json!([expected, expected]), "{lto:?} {linker:?} {flags:?}");
                }
            }
        }
    }
}

#[test]
fn shared_symbolic_weak_memory64() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "weak_symbolic",
        "__attribute__((weak)) int value=42; int *p=&value; int result(void){return *p;}",
        &[PIC, &["--target=wasm64-unknown-unknown"]].concat(),
    );
    let names = "console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(\
        require('fs').readFileSync(process.argv[1]))).map(e=>e.name)))";
    for linker in LINKERS {
        for (flags, expected) in [(&[][..], 10), (&["-Bsymbolic"], 42), (&["-Bsymbolic", "--no-export-dynamic"], 42)] {
            let all = [&["--shared", "-mwasm64", "--export=result", "--export=__wasm_call_ctors"][..], flags].concat();
            let out = t.link(&[&obj], &all, linker);
            let exports = node_json(memory64_node_flags(), names, &[&out]);
            assert!(exports.as_array().unwrap().contains(&json!("value")), "{exports}");
            let value = t.shared_execute(&out, "[a.result(),b.result()]", "{value:1024}", true, 0);
            assert_eq!(value, json!([expected, expected]), "{linker:?} {flags:?}");
        }
    }
}

/// wasm-ld (still 23) drops `export_name` aliases in its own partial
/// output, so bald produces the partial and both linkers consume it.
#[test]
fn many_named_exports_survive_partial_links() {
    let Some(t) = W::new() else { return };
    for count in [8, 9, 4096] {
        let source: String = (0..count)
            .map(|i| format!("__attribute__((export_name(\"export{i}\"))) int func{i}(void){{return {i};}}"))
            .collect();
        let obj = t.obj(&format!("named-exports-{count}"), &source, &[]);
        let partial = t.path("named-exports.o");
        t.run_ok(BALD, &argv(&[&"-r", &obj, &"-o", &partial]));
        let mut expected: Vec<(String, i64)> = (0..count).map(|i| (format!("export{i}"), i)).collect();
        expected.sort();
        let expected: Value = expected.into_iter().map(|(n, v)| json!([n, v])).collect();
        for consumer in LINKERS {
            let out = t.link(&[&partial], &[], consumer);
            let value = execute_with(
                &out,
                "Object.entries(e).filter(([n,v])=>n.startsWith('export')).map(([n,v])=>[n,v()]).sort()",
                "{}",
            );
            assert_eq!(value, expected, "{count} {consumer:?}");
        }
    }
}

#[test]
fn selected_visibility_survives_partial_links() {
    let Some(t) = W::new() else { return };
    for data in [false, true] {
        let definitions: Vec<_> = [(true, false), (true, true), (false, false), (false, true)]
            .iter()
            .enumerate()
            .map(|(i, &(weak, hidden))| {
                let attr = format!(
                    "{}visibility(\"{}\")",
                    if weak { "weak," } else { "" },
                    if hidden { "hidden" } else { "default" }
                );
                let body = if data {
                    format!("int value={};", 11 + i)
                } else {
                    format!("int value(void){{return {};}}", 11 + i)
                };
                t.obj(&format!("visibility-{data}-{i}"), &format!("__attribute__(({attr})) {body}"), &[])
            })
            .collect();
        let declaration = if data { "extern int value;" } else { "int value(void);" };
        let read = if data { "value" } else { "value()" };
        let caller = t.obj(
            &format!("caller-{data}"),
            &format!("{declaration} __attribute__((visibility(\"default\"))) int caller(void){{return {read};}}"),
            &[],
        );
        let hidden_decl = t.obj(
            &format!("hidden-declaration-{data}"),
            &format!("__attribute__((visibility(\"hidden\"))) {declaration} int reference(void){{return {read};}}"),
            &[],
        );
        for (a, b) in [(0, 1), (2, 1), (3, 0)] {
            for (a, b) in [(a, b), (b, a)] {
                let winner = if a >= 2 || b < 2 { a } else { b };
                let exported = winner % 2 == 0;
                for producer in LINKERS {
                    let mut inputs =
                        vec![caller.clone(), hidden_decl.clone(), definitions[a].clone(), definitions[b].clone()];
                    // wasm-ld 23 writes a malformed name section when it
                    // partially links its own -r output, and then crashes
                    // reading it, so only bald produces the second stage;
                    // both linkers still consume each stage.
                    let stages = if producer == Linker::Lld { 2 } else { 3 };
                    for stage in 0..stages {
                        for consumer in LINKERS {
                            let out = t.link(&inputs, &["--export-dynamic"], consumer);
                            assert_eq!(
                                execute_with(&out, "[e.caller(), 'value' in e]", "{}"),
                                json!([11 + winner, exported]),
                                "{data} {a} {b} {producer:?} {consumer:?} {stage}"
                            );
                        }
                        if stage < stages - 1 {
                            let partial = t.path(&format!("visibility-stage-{stage}.o"));
                            let mut args = argv(&[&"-r"]);
                            args.extend(inputs.iter().map(Into::into));
                            args.extend(argv(&[&"-o", &partial]));
                            t.run_ok(producer, &args);
                            inputs = vec![partial];
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn shared_weak_export_liveness() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "weak_exports",
        "__attribute__((weak)) int value=42;
         __attribute__((weak,noinline)) int visible(void){return 0;}
         __attribute__((weak,noinline,visibility(\"hidden\"))) int hidden(void){return 0;}
         __attribute__((weak)) int unused(void){return 1;}
         int result(void){return value+visible()+hidden();}",
        PIC,
    );
    for linker in LINKERS {
        for extra in [&[][..], &["--no-gc-sections"]] {
            let flags = [
                &["--shared", "-Bsymbolic", "--no-export-dynamic", "--export=result", "--export=__wasm_call_ctors"][..],
                extra,
            ]
            .concat();
            let out = t.link(&[&obj], &flags, linker);
            let names = entry_names(&out, MODULE_EXPORTS);
            let has = |name: &str| names.iter().any(|n| n == name);
            assert!(has("value") && has("visible") && !has("hidden"), "{names:?}");
            assert_eq!(has("unused"), !extra.is_empty(), "{linker:?} {extra:?}");
            assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]));
        }
    }
}

#[test]
fn shared_allocation_metadata_and_addends() {
    let Some(t) = W::new() else { return };
    let obj = t.obj(
        "aligned_side",
        "int values[3] __attribute__((aligned(128)))={1,2,42}; int *p=&values[2]; int result(void){return *p;}",
        PIC,
    );
    for linker in LINKERS {
        let out = t.link(&[&obj], &["--shared", "--export=__wasm_call_ctors", "--export=result"], linker);
        let [memory_size, alignment, _, table_alignment] = dylink_memory_info(&out);
        assert_eq!(alignment, 7);
        assert!(memory_size >= 16);
        assert_eq!(table_alignment, 0);
        assert_eq!(t.shared(&out, "[a.result(),b.result()]"), json!([42, 42]));
    }
}
