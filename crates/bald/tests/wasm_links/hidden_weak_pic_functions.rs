//! An address of an undefined hidden weak function in a PIC side module is
//! null and needs no import; a default-visibility one stays a `GOT.func`
//! import, as wasm-ld writes it.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

const SOURCE: &str = "extern int f(void) __attribute__((weak{visibility}));int (*get(void))(void){return f;}";

/// `module name` of each import of `module.wasm`.
fn imports(t: &AsmLinks) -> Vec<String> {
    let script = "const m=new WebAssembly.Module(require('fs').readFileSync('module.wasm'));\
                  for(const i of WebAssembly.Module.imports(m))console.log(i.module+' '+i.name);";
    t.tool("node", &["-e", script]).lines().map(str::to_owned).collect()
}

/// Pinned wasm-ld 23 crashes on the valid hidden case, so only bald links it.
#[test]
fn a_hidden_weak_function_address_is_null_without_an_import() {
    let Some(t) = AsmLinks::ready(&["clang", "node"], false) else { return };
    let flags = ["--target=wasm32", "-fPIC", "-O1"];
    let hidden = t.compile("clang", "weak_func.c", &flags, &SOURCE.replace("{visibility}", ",visibility(\"hidden\")"));
    t.run_ok(&t.bald("wasm-ld"), &["--shared", "--export=get", "-o", "module.wasm", &hidden]);
    let found = imports(&t);
    assert!(!found.iter().any(|import| import.ends_with(" f")), "{found:?}");
    let execute = "const m=new WebAssembly.Module(require('fs').readFileSync('module.wasm'));\
                   const env={memory:new WebAssembly.Memory({initial:2}),\
                   __indirect_function_table:new WebAssembly.Table({initial:10,element:'anyfunc'}),\
                   __memory_base:0,__table_base:1};\
                   console.log(new WebAssembly.Instance(m,{env}).exports.get());";
    assert_eq!(t.tool("node", &["-e", execute]).trim(), "0");
    let ordinary = t.compile("clang", "default_weak.c", &flags, &SOURCE.replace("{visibility}", ""));
    for linker in t.lld_pair(Flavor::WasmLd) {
        t.run_ok(&linker, &["--shared", "--export=get", "-o", "module.wasm", &ordinary]);
        let found = imports(&t);
        assert!(found.iter().any(|import| import == "GOT.func f"), "{}: {found:?}", linker.display());
    }
}
