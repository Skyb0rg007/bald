//! Undefined imports from raw objects: names, modules, types and kinds.

use bald_test_support_wasm_objects::{
    I32_RESULT, LINKERS, Linker, Object, PRODUCER_SEQUENCES, Scratch, cat, execute, import_names, insert_section, name,
    symbols, u, vec,
};

const NONFUNCTION_IMPORTS: [(u8, &[u8], &str); 4] = [
    (0, b"\0", "()=>{}"),
    (2, b"\x7f\0", "42"),
    (4, b"\0\0", "new WebAssembly.Tag({parameters:[]})"),
    (5, b"\x70\0\x01", "new WebAssembly.Table({initial:1,element:\"anyfunc\"})"),
];

/// Holds after each sequence of partial links by bald and wasm-ld, with
/// either final linker.
#[test]
fn undefined_imports_without_explicit_names_take_the_explicit_field() {
    let Some(t) = Scratch::new(&[], true) else { return };
    for (kind, ty, host) in NONFUNCTION_IMPORTS {
        let types: &[&[u8]] = &[b"\x60\0\0"];
        let a =
            t.object("default", &Object { types, imports: &[("same", kind, "env", "same", ty)], ..Object::default() });
        symbols(&a, &[cat(&[&[kind], &u(0x90), b"\0"])]);
        let b = t.object(
            "explicit",
            &Object { types, imports: &[("same", kind, "env", "actual", ty)], ..Object::default() },
        );
        for inputs in [[a.clone(), b.clone()], [b.clone(), a.clone()]] {
            for stages in PRODUCER_SEQUENCES {
                let objects = t.partials(&inputs, stages);
                for linker in LINKERS {
                    let out = t.link_with(linker, &objects, &["--allow-undefined", "--no-gc-sections"], "out.wasm");
                    let modules = execute(&out, "WebAssembly.Module.imports(m)", &format!("{{env:{{actual:{host}}}}}"));
                    let modules: Vec<_> = modules
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| format!("{}.{}", i["module"].as_str().unwrap(), i["name"].as_str().unwrap()))
                        .collect();
                    assert_eq!(
                        modules,
                        ["env.actual"],
                        "kind {kind}, {stages:?} then {linker:?}, first {:?}",
                        inputs[0]
                    );
                }
            }
        }
    }
}

#[test]
fn unresolved_table_imports_of_one_symbol_must_agree_on_type() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let a = t.object("table-a", &Object { imports: &[("same", 5, "env", "host", b"\x70\0\x01")], ..Object::default() });
    for ty in [&b"\x6f\0\x01"[..], b"\x70\0\x02", b"\x70\x01\x01\x02"] {
        let b = t.object("table-b", &Object { imports: &[("same", 5, "env", "host", ty)], ..Object::default() });
        for flags in [&["--allow-undefined", "--no-gc-sections"][..], &["-r"]] {
            let error = t.link_error(&[a.clone(), b.clone()], flags);
            assert!(error.contains("type mismatch"), "{ty:x?} {flags:?}: {error}");
        }
    }
    let b = t
        .object("table-other", &Object { imports: &[("other", 5, "env", "host", b"\x6f\0\x01")], ..Object::default() });
    let out = t.link(&[a, b], &["--allow-undefined", "--no-gc-sections"], "out.wasm");
    let host = "(()=>{let n=0;return {env:{get host(){return new WebAssembly.Table(\
                {initial:1,element:n++?\"externref\":\"anyfunc\"})}}}})()";
    assert_eq!(import_names(&out, host).len(), 2);
}

/// Partial links check every import kind; final links check nonfunction
/// imports.
#[test]
fn partial_and_final_links_check_import_modules_and_names() {
    let Some(t) = Scratch::new(&[], false) else { return };
    for (kind, ty, _) in NONFUNCTION_IMPORTS {
        let types: &[&[u8]] = &[b"\x60\0\0"];
        let a = t
            .object("module-a", &Object { types, imports: &[("same", kind, "env", "field", ty)], ..Object::default() });
        for (module, field, diagnostic) in
            [("other", "field", "import module mismatch"), ("env", "other", "import name mismatch")]
        {
            let b = t.object(
                "module-b",
                &Object { types, imports: &[("same", kind, module, field, ty)], ..Object::default() },
            );
            for flags in [&["-r"][..], &["--allow-undefined", "--no-gc-sections"]] {
                if kind == 0 && flags[0] != "-r" {
                    continue;
                }
                let error = t.link_error(&[a.clone(), b.clone()], flags);
                assert!(error.contains(diagnostic), "kind {kind} {flags:?}: {error}");
            }
        }
    }
}

/// LLD checks a kind conflict only when the later symbol is a function.
#[test]
fn undefined_symbols_of_different_kinds_conflict() {
    let Some(t) = Scratch::new(&[], true) else { return };
    let kinds: [(u8, &[u8]); 5] = [(0, b"\0"), (1, b""), (2, b"\x7f\0"), (4, b"\0\0"), (5, b"\x70\0\x01")];
    for (i, &(ka, ta)) in kinds.iter().enumerate() {
        for &(kb, tb) in &kinds[i + 1..] {
            let objects: Vec<_> = [(ka, ta), (kb, tb)]
                .iter()
                .map(|&(kind, ty)| {
                    let imports: &[_] = if kind == 1 { &[] } else { &[("same", kind, "env", "same", ty)] };
                    let obj = t.object(
                        &format!("kind-{kind}"),
                        &Object { types: &[b"\x60\0\0"], imports, ..Object::default() },
                    );
                    if kind == 1 {
                        symbols(&obj, &[cat(&[b"\x01", &u(0x10), &name("same")])]);
                    }
                    obj
                })
                .collect();
            for reverse in [false, true] {
                let inputs: Vec<_> = if reverse { objects.iter().rev().cloned().collect() } else { objects.clone() };
                for flags in [
                    &["--allow-undefined", "--no-gc-sections"][..],
                    &["--unresolved-symbols=import-dynamic", "--no-gc-sections"],
                    &["-r"],
                ] {
                    let context = format!("kinds {ka}/{kb}, reverse {reverse}, {flags:?}");
                    let reference = t.try_link(Linker::Lld, &inputs, flags, "ref.wasm");
                    assert_eq!(reference.status.success(), !(reverse && ka == 0), "{context}");
                    let error = t.link_error(&inputs, flags);
                    assert!(error.contains("symbol kind mismatch") && error.contains("same"), "{context}: {error}");
                }
            }
        }
    }
    for linker in LINKERS {
        let imports = [("one", 0, "a", "field", &b"\0"[..]), ("two", 0, "b", "field", b"\0")];
        let obj = t.object("distinct", &Object { types: &[I32_RESULT], imports: &imports, ..Object::default() });
        let out = t.link_with(linker, &[obj], &["--allow-undefined", "--no-gc-sections"], "out.wasm");
        assert_eq!(import_names(&out, "{a:{field:()=>1},b:{field:()=>2}}").len(), 2, "{linker:?}");
    }
}

/// Nonfunction input exports are outside the supported object ABI.
#[test]
fn input_exports_of_imports_link_only_for_functions() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let host = "{env:{host:()=>42,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:1})}}";
    let obj = t.object(
        "reexport",
        &Object { types: &[I32_RESULT], imports: &[("host", 0, "env", "host", b"\0")], ..Object::default() },
    );
    insert_section(&obj, 2, 7, vec(&[cat(&[&name("result"), b"\0\0"])]));
    for mode in [&[][..], &["--shared"], &["--pie"]] {
        for partial in [false, true] {
            let objects = if partial {
                vec![t.link(std::slice::from_ref(&obj), &["-r"], "combined.o")]
            } else {
                vec![obj.clone()]
            };
            let flags = [mode, &["--allow-undefined"]].concat();
            let out = t.link(&objects, &flags, "out.wasm");
            assert_eq!(execute(&out, "e.result()", host), 42, "{mode:?} partial {partial}");
            let (out, _) = t.warm(&objects, &flags, "reexports");
            assert_eq!(execute(&out, "e.result()", host), 42, "warm {mode:?} partial {partial}");
        }
    }
    for (kind, ty, export_kind) in [(2, &b"\x7f\0"[..], 3), (5, b"\x70\0\x01", 1), (4, b"\0\0", 4)] {
        let obj = t.object(
            "nonfunction",
            &Object { types: &[b"\x60\0\0"], imports: &[("host", kind, "env", "host", ty)], ..Object::default() },
        );
        insert_section(&obj, 2, 7, vec(&[cat(&[&name("result"), &[export_kind, 0]])]));
        for flags in [&[][..], &["--shared"], &["--pie"], &["-r"]] {
            let error = t.link_error(std::slice::from_ref(&obj), &[flags, &["--allow-undefined"]].concat());
            assert!(error.contains("only function exports"), "kind {kind} {flags:?}: {error}");
        }
    }
}

const C_HOST: &str = "{env:{renamed:x=>x+7},'GOT.mem':{value:new WebAssembly.Global({value:'i32',mutable:true},4096)}}";

#[test]
fn explicit_import_name_applies_to_plain_references() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let named =
        t.compile("named", "__attribute__((import_name(\"renamed\"))) int f(int); int named(int x){return f(x);}", &[]);
    let plain = t.compile("plain", "int f(int); int plain(int x){return f(x);}", &[]);
    for order in [[named.clone(), plain.clone()], [plain.clone(), named.clone()]] {
        for policy in [&[][..], &["--unresolved-symbols=ignore-all"], &["--warn-unresolved-symbols"]] {
            for linker in LINKERS {
                let flags = [&["--export=named", "--export=plain"][..], policy].concat();
                let out = t.link_with(linker, &order, &flags, "out.wasm");
                let calls = execute(&out, "[e.named(3),e.plain(3)]", C_HOST);
                assert_eq!(calls, serde_json::json!([10, 10]), "{linker:?} {policy:?} {:?}", order[0]);
            }
        }
    }
}

#[test]
fn ignored_undefined_function_has_one_address() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let a = t.compile("a", "void f(void); void *a(void){return f;}", &[]);
    let b = t.compile("b", "void f(void); void *b(void){return f;}", &[]);
    for policy in ["--unresolved-symbols=ignore-all", "--warn-unresolved-symbols"] {
        for linker in LINKERS {
            let out = t.link_with(linker, &[a.clone(), b.clone()], &["--export=a", "--export=b", policy], "out.wasm");
            assert_eq!(execute(&out, "e.a()===e.b()", C_HOST), true, "{linker:?} {policy}");
        }
    }
}

#[test]
fn nonshared_thread_local_pointer_to_an_import_gets_a_dynamic_fixup() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let source = "extern int value; _Thread_local int *volatile pointer=&value; int run(void){return *pointer;}";
    let object = t.compile("tls", source, &["-matomics", "-mbulk-memory"]);
    let flags = ["--export=run", "--export-if-defined=__wasm_apply_data_relocs", "--unresolved-symbols=import-dynamic"];
    let expression = "(new DataView(e.memory.buffer).setInt32(4096,23,true),e.__wasm_apply_data_relocs(),e.run())";
    for linker in LINKERS {
        let out = t.link_with(linker, std::slice::from_ref(&object), &flags, "out.wasm");
        assert_eq!(execute(&out, expression, C_HOST), 23, "{linker:?}");
    }
}

/// A partial link keeps two imports of one field that differ only in type.
#[test]
fn partial_import_identity_includes_the_type() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let imports = [("one", 0, "env", "host", &b"\0"[..]), ("two", 0, "env", "host", b"\x01")];
    let obj = t
        .object("imports", &Object { types: &[I32_RESULT, b"\x60\0\x01\x7e"], imports: &imports, ..Object::default() });
    let partial = t.link(&[obj], &["-r"], "partial.o");
    let out = t.link(&[partial], &["--no-gc-sections", "--allow-undefined"], "out.wasm");
    assert_eq!(import_names(&out, "{env:{host:()=>0}}").len(), 2);
}
