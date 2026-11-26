//! Signatures of synthetic functions, TLS helpers and mismatched calls,
//! compared with wasm-ld.

use bald_test_support_wasm_objects::{
    I32_RESULT, Import, LINKERS, Linker, Object, PAD, Scratch, cat, execute, name, node_runs_wasm64, relocate, symbols,
    u,
};
use std::process::Command;

#[test]
fn the_synthetic_constructor_dispatcher_has_a_fixed_abi() {
    let Some(t) = Scratch::new(&[], false) else { return };
    let body = cat(&[b"\0\x10", PAD, b"\x0b"]);
    let obj = t.object(
        "ctor-abi",
        &Object {
            types: &[I32_RESULT],
            imports: &[("__wasm_call_ctors", 0, "env", "__wasm_call_ctors", b"\0")],
            functions: &[("result", 0, &body)],
            ..Object::default()
        },
    );
    relocate(&obj, 10, &[b"\0\x04\0"]);
    assert!(t.link_error(&[obj], &["--export=result"]).contains("__wasm_call_ctors signature"));
}

#[test]
fn mismatched_calls_trap_on_every_route_and_warn() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let consumer = t.compile(
        "calls",
        "extern int host(void); int (*ptr)(void)=host; int result(void){return host();} int indirect(void){return ptr();}",
        &[],
    );
    let flags = ["--export=result", "--export=indirect", "--export=host"];
    let expr = "[e.host(7), ...[e.result,e.indirect].map(f=>{try{f();return false}\
                catch(x){return x instanceof WebAssembly.RuntimeError}})]";
    for weak in [false, true] {
        let attribute = if weak { "__attribute__((weak)) " } else { "" };
        let provider = t.compile("callee", &format!("{attribute}int host(int x){{return x;}}"), &[]);
        for reverse in [false, true] {
            let inputs =
                if reverse { [provider.clone(), consumer.clone()] } else { [consumer.clone(), provider.clone()] };
            for partial in [false, true] {
                for linker in LINKERS {
                    let context = format!("weak {weak}, reverse {reverse}, partial {partial}, {linker:?}");
                    let mut objects = inputs.to_vec();
                    if partial {
                        let p = t.link_with(linker, &inputs, &["-r"], "combined.o");
                        objects = vec![t.link_with(linker, &[p], &["-r"], "combined2.o")];
                    }
                    let out = t.link_with(linker, &objects, &flags, "out.wasm");
                    assert_eq!(execute(&out, expr, "{}"), serde_json::json!([7, true, true]), "{context}");
                    if !partial {
                        let error = t.link_error_with(linker, &objects, &[&flags[..], &["--fatal-warnings"]].concat());
                        assert!(error.contains("signature mismatch"), "{context}: {error}");
                    }
                }
            }
        }
    }
}

const TLS_HOST: &str = "{env:{__tls_base:new WebAssembly.Global({value:\"i32\",mutable:true},0),\
                        __wasm_set_tls_base:()=>{},__wasm_get_tls_base:()=>0}}";

/// wasm-ld owns the reference decision independently of bald's diagnostics.
#[test]
fn cooperative_tls_helpers_need_abi_signatures_without_shared_memory() {
    let Some(t) = Scratch::new(&[], true) else { return };
    let helpers: [(&str, &[u8], &[u8]); 2] = [
        ("__wasm_set_tls_base", b"\x60\x01\x7f\0", b"\0\x0b"),
        ("__wasm_get_tls_base", b"\x60\0\x01\x7f", b"\0\x41\0\x0b"),
    ];
    for (helper, signature, body) in helpers {
        let variants: [(&[u8], &[u8], bool); 4] = [
            (signature, body, true),
            (b"\x60\0\0", b"\0\x0b", false),
            (b"\x60\x01\x7e\0", b"\0\x0b", false),
            (b"\x60\0\x01\x7e", b"\0\x42\0\x0b", false),
        ];
        for (ty, code, valid) in variants {
            for shared in [false, true] {
                let context = format!("{helper} {ty:x?} shared {shared}");
                let obj = t.object(
                    "helper",
                    &Object {
                        types: &[ty],
                        functions: &[(helper, 0, code)],
                        data: &[(Some("tls"), ".tdata", 2, b"\x2a\0\0\0", false)],
                        features: &["atomics", "bulk-memory", "mutable-globals"],
                        ..Object::default()
                    },
                );
                let export = format!("--export={helper}");
                let mut flags = vec!["--cooperative-threading", "--no-gc-sections", &export];
                if shared {
                    flags.extend(["--shared-memory", "--max-memory=262144"]);
                    assert!(t.link_error(&[obj], &flags).contains("incompatible"), "{context}");
                    continue;
                }
                if valid {
                    let out = t.link(std::slice::from_ref(&obj), &flags, "out.wasm");
                    let expr = if helper.contains("set") {
                        format!("e.{helper}(0)===undefined")
                    } else {
                        format!("e.{helper}()===0")
                    };
                    assert_eq!(execute(&out, &expr, TLS_HOST), true, "{context}");
                } else {
                    let error = t.link_error(std::slice::from_ref(&obj), &flags);
                    assert!(error.contains(&format!("function signature mismatch: {helper}")), "{context}: {error}");
                }
                let out = t.link_with(Linker::Lld, &[obj], &flags, "out.wasm");
                if !valid && helper.contains("set") {
                    let js = "const m=new WebAssembly.Module(require(\"fs\").readFileSync(process.argv[1]));\
                              try{new WebAssembly.Instance(m,{env:{__wasm_get_tls_base:()=>0}});process.exit(1)}\
                              catch(e){if(!(e instanceof WebAssembly.RuntimeError))throw e}";
                    let status = Command::new("node").arg("-e").arg(js).arg(&out).status().unwrap();
                    assert!(status.success(), "{context}: wasm-ld's module should trap at instantiation");
                } else {
                    assert_eq!(execute(&out, "true", TLS_HOST), true, "{context}");
                }
            }
        }
    }
}

#[test]
fn cooperative_tls_helpers_may_be_weak_imported_or_memory64() {
    let Some(t) = Scratch::new(&[], false) else { return };
    for wide in [false, true] {
        if wide && !node_runs_wasm64() {
            continue;
        }
        let pointer = if wide { 0x7e } else { 0x7f };
        let get_body = cat(&[b"\0", if wide { b"\x42" } else { b"\x41" }, b"\0\x0b"]);
        for (weak, imported) in [(false, false), (true, false), (false, true)] {
            let signatures: [&[u8]; 2] = [&[0x60, 1, pointer, 0], &[0x60, 0, 1, pointer]];
            let imports: &[Import] = if imported {
                &[
                    ("__wasm_set_tls_base", 0, "env", "__wasm_set_tls_base", b"\0"),
                    ("__wasm_get_tls_base", 0, "env", "__wasm_get_tls_base", b"\x01"),
                ]
            } else {
                &[]
            };
            let defined = [("__wasm_set_tls_base", 0, &b"\0\x0b"[..]), ("__wasm_get_tls_base", 1, &get_body)];
            let mut features = vec!["bulk-memory", "mutable-globals"];
            if wide {
                features.push("memory64");
            }
            let obj = t.object(
                "helpers",
                &Object {
                    types: &signatures,
                    imports,
                    functions: if imported { &[] } else { &defined },
                    data: &[(Some("tls"), ".tdata", 2, b"\x2a\0\0\0", false)],
                    features: &features,
                    memory64: wide,
                    ..Object::default()
                },
            );
            if weak {
                symbols(
                    &obj,
                    &[
                        cat(&[b"\0\x01\0", &name("__wasm_set_tls_base")]),
                        cat(&[b"\0\x01\x01", &name("__wasm_get_tls_base")]),
                        cat(&[b"\x01", &u(0x100), &name("tls"), b"\0\0\x04"]),
                    ],
                );
            }
            let mut flags = vec!["--cooperative-threading", "--no-gc-sections"];
            if wide {
                flags.push("-mwasm64");
            }
            let out = t.link(&[obj], &flags, "out.wasm");
            let zero = if wide { "0n" } else { "0" };
            let host = format!("{{env:{{__wasm_set_tls_base:()=>{{}},__wasm_get_tls_base:()=>{zero}}}}}");
            assert_eq!(execute(&out, "true", &host), true, "wide {wide} weak {weak} imported {imported}");
        }
    }
}
