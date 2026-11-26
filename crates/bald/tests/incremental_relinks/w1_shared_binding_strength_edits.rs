//! Warm relinks of a shared library whose definitions flip between weak and
//! strong binding run like wasm-ld's and a fresh link's output.

use bald_test_support_wasm_objects::{Linker, Scratch};
use std::path::{Path, PathBuf};
use std::process::Command;

const LOADER: &str = r"const fs=require('fs');
const host=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({initial:4});new DataView(memory.buffer).setInt32(1024,77,true);
const table=new WebAssembly.Table({element:'anyfunc',initial:128});table.set(1,host.hook);
const e=new WebAssembly.Instance(m,{env:{memory,__indirect_function_table:table,__memory_base:4096,__table_base:16,
__stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},250000),hook:host.hook},
'GOT.func':{hook:new WebAssembly.Global({value:'i32',mutable:true},1)},
'GOT.mem':{shared_value:new WebAssembly.Global({value:'i32',mutable:true},1024)}}).exports;
e.__wasm_apply_data_relocs?.();
console.log(JSON.stringify([e.direct(2),e.indirect(2),e.global_read(),e.alias(2)]));";

fn run(module: &Path, host: &Path) -> String {
    let output = Command::new("node").arg("-e").arg(LOADER).arg(module).arg(host).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn compile(t: &Scratch, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let sections = [&["-ffunction-sections", "-fdata-sections"][..], flags].concat();
    t.compile(name, source, &sections)
}

#[test]
fn shared_binding_strength_edits_match_fresh_runtime() {
    let Some(t) = Scratch::new(&["clang"], true) else { return };
    let host = compile(&t, "f249_host", "int hook(int x){return x+100;}", &[]);
    let host = t.link_with(Linker::Lld, &[host], &["--export=hook"], "f249-host.wasm");
    let flags = ["--shared", "--export=direct", "--export=indirect", "--export=global_read", "--export=alias"];
    let warm = t.path("f249-warm.wasm");
    for (weak, bias) in [(true, 20), (false, 30), (true, 45)] {
        let attribute = if weak { "weak," } else { "" };
        let source = format!(
            "__attribute__(({attribute}noinline,visibility(\"default\"))) int hook(int x){{return x+{bias};}} \
             __attribute__(({attribute}visibility(\"default\"))) int shared_value=3; \
             __attribute__((visibility(\"hidden\"))) int (*volatile fp)(int)=hook; \
             __attribute__((visibility(\"hidden\"))) int *volatile gp=&shared_value; \
             int direct(int x){{return hook(x);}} int indirect(int x){{return fp(x);}} \
             int global_read(void){{return *gp;}} int alias(int) __attribute__((alias(\"direct\")));"
        );
        let obj = compile(&t, "f249_side", &source, &["-fPIC"]);
        let reference = t.link_with(Linker::Lld, std::slice::from_ref(&obj), &flags, "f249-lld.wasm");
        let expected = run(&reference, &host);
        for _ in 0..2 {
            let mut command = Linker::Bald.command();
            command.env("BALD_CACHE", t.path("f249-cache")).args(["--incremental", "--stats"]);
            let result = command.args(flags).arg(&obj).arg("-o").arg(&warm).output().unwrap();
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            assert_eq!(run(&warm, &host), expected, "{weak} {bias}");
        }
        let fresh = t.link(std::slice::from_ref(&obj), &flags, "f249-fresh.wasm");
        assert_eq!(run(&fresh, &host), expected, "{weak} {bias}");
    }
}
