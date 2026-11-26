//! Non-PIC-mode wasm links against a PIC shared library: imports, startup
//! fixups and execution.

use bald_test_support_wasm_objects::{LINKERS, Linker, Scratch, execute};
use std::path::PathBuf;

const PIC: &[&str] = &["-O2", "-fPIC", "-fvisibility=default"];

/// `side.so`, linked by the reference wasm-ld, and `main.o`, whose `run`
/// reads `side_var` directly or through a data pointer and may reference
/// an absent `missing`.
fn inputs(t: &Scratch, pointers: bool, missing: bool) -> [PathBuf; 2] {
    let side = t.compile("side", "int side_var=7; int side_fn(int x){return x+1;}", PIC);
    let side = t.link_with(Linker::Lld, &[side], &["-shared", "--experimental-pic"], "side.so");
    let mut source = String::from("int side_fn(int); extern int side_var; ");
    source.push_str(if pointers {
        "int *ptr=&side_var; int run(int x){return side_fn(x)+*ptr;}"
    } else {
        "int run(int x){return side_fn(x)+side_var;}"
    });
    if missing {
        source.push_str("extern int missing(int); int absent(void){return missing(1);}");
    }
    [t.compile("main", &source, PIC), side]
}

#[test]
fn dynamic_main_imports_functions_data_and_runs_initializers() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let imports =
        "{env:{side_fn:x=>x+1},\"GOT.mem\":{side_var:new WebAssembly.Global({value:\"i32\",mutable:true},4096)}}";
    let run = "(()=>{new DataView(e.memory.buffer).setUint32(4096,7,true);\
               if(e.__wasm_apply_data_relocs)e.__wasm_apply_data_relocs();e.__wasm_call_ctors();\
               return [WebAssembly.Module.imports(m).map(i=>i.module+\".\"+i.name).sort(),e.run(5)]})()";
    for pointers in [false, true] {
        let objects = inputs(&t, pointers, false);
        for policy in [&[][..], &["--unresolved-symbols=import-dynamic"]] {
            for linker in [Linker::Lld, Linker::Bald] {
                let flags = [
                    &["-Bdynamic", "--export=run", "--export=__wasm_call_ctors"][..],
                    &["--export-if-defined=__wasm_apply_data_relocs"],
                    policy,
                ]
                .concat();
                let out = t.link_with(linker, &objects, &flags, "out.wasm");
                let result = execute(&out, run, imports);
                assert_eq!(
                    result,
                    serde_json::json!([["GOT.mem.side_var", "env.side_fn"], 13]),
                    "{linker:?} pointers={pointers} {policy:?}"
                );
            }
        }
    }
}

#[test]
fn static_input_mode_and_unprovided_symbols_still_fail() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let objects = inputs(&t, false, true);
    for linker in LINKERS {
        for (flags, message) in [(&["-Bstatic"][..], "static"), (&["-Bdynamic", "--export=absent"], "missing")] {
            let result = t.try_link(linker, &objects, &[flags, &["--export=run"]].concat(), "bad.wasm");
            assert!(!result.status.success(), "{linker:?} {flags:?}");
            assert!(String::from_utf8_lossy(&result.stderr).contains(message), "{linker:?} {flags:?}");
        }
    }
}
