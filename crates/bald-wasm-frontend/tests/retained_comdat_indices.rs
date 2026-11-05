#![cfg(target_os = "linux")]
//! Real COMDATs, imports, constructors, and unvisited function aliases.
use bald_wasm_binary::binary::Reader;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

fn custom<'a>(bytes: &'a [u8], label: &str) -> Reader<'a> {
    let mut reader = Reader::new(bytes);
    reader.take(8).unwrap();
    while !reader.done() {
        let kind = reader.byte().unwrap();
        let mut body = Reader::new(reader.blob().unwrap());
        if kind == 0 && body.name_ref().unwrap() == label {
            return Reader::new(&body.bytes[body.pos..]);
        }
    }
    panic!("missing {label}");
}
fn function_names(bytes: &[u8]) -> BTreeMap<u32, String> {
    let mut reader = custom(bytes, "name");
    while !reader.done() {
        let kind = reader.byte().unwrap();
        let mut body = Reader::new(reader.blob().unwrap());
        if kind == 1 {
            return (0..body.u32().unwrap()).map(|_| (body.u32().unwrap(), body.name().unwrap())).collect();
        }
    }
    panic!("missing function names");
}
fn comdat_function(bytes: &[u8], label: &str) -> u32 {
    let mut reader = custom(bytes, "linking");
    assert_eq!(reader.u32().unwrap(), 2);
    while !reader.done() {
        let kind = reader.byte().unwrap();
        let mut body = Reader::new(reader.blob().unwrap());
        if kind != 7 {
            continue;
        }
        for _ in 0..body.u32().unwrap() {
            let group = body.name().unwrap();
            assert_eq!(body.u32().unwrap(), 0);
            for _ in 0..body.u32().unwrap() {
                let kind = body.byte().unwrap();
                let index = body.u32().unwrap();
                if group == label && kind == 1 {
                    return index;
                }
            }
        }
    }
    panic!("missing function COMDAT {label}");
}
fn run(tool: &str, args: &[&str], path: &Path) -> String {
    let output = Command::new(tool).args(args).arg(path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}
#[test]
fn retained_comdats_and_unvisited_aliases_follow_finalized_indices() {
    for wide in [false, true] {
        for constructors in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("input.cc");
            std::fs::write(
                &source,
                "template<class T> __attribute__((noinline)) T twice(T x){return x*2;}\n\
                 template<class T> T storage=3; extern \"C\" int host(int);\n\
                 extern \"C\" int result(int x){return twice(x)+storage<int>+host(x);}\n\
                 extern \"C\" int alias_twice(int) __attribute__((alias(\"_Z5twiceIiET_S0_\")));\n\
                 #if CONSTRUCTORS\n\
                 extern \"C\" __attribute__((constructor(123))) void init(){storage<int> =4;}\n\
                 #endif\n",
            )
            .unwrap();
            let object = dir.path().join("input.o");
            let compile = Command::new("clang")
                .args([if wide { "--target=wasm64" } else { "--target=wasm32" }, "-O1", "-c"])
                .arg(if constructors { "-DCONSTRUCTORS=1" } else { "-DCONSTRUCTORS=0" })
                .arg(&source)
                .arg("-o")
                .arg(&object)
                .output()
                .unwrap();
            assert!(compile.status.success(), "{}", String::from_utf8_lossy(&compile.stderr));
            for no_gc in [false, true] {
                let output = dir.path().join("output.wasm");
                let mut args =
                    vec!["--no-entry", "--export=result", "--emit-relocs", "--no-demangle", "--allow-undefined"];
                if wide {
                    args.push("-mwasm64");
                }
                if no_gc {
                    args.push("--no-gc-sections");
                }
                args.extend([object.to_str().unwrap(), "-o", output.to_str().unwrap()]);
                bald_wasm_frontend::run_impl(&args, false).unwrap();
                let bytes = std::fs::read(&output).unwrap();
                let index = comdat_function(&bytes, "_Z5twiceIiET_S0_");
                assert_eq!(function_names(&bytes)[&index], "_Z5twiceIiET_S0_");
                let symbols = run("llvm-readobj", &["--symbols"], &output);
                let alias = symbols.split("  Symbol {").find(|s| s.contains("\n    Name: alias_twice\n")).unwrap();
                assert!(alias.contains(&format!("ElementIndex: 0x{index:X}")), "{alias}");
                if !wide {
                    let expected = if constructors { 34 } else { 33 };
                    let js = format!(
                        "WebAssembly.instantiate(require('fs').readFileSync(process.argv[1]),{{env:{{host:x=>x}}}}).then(({{instance:i}})=>{{if(i.exports.result(10)!=={expected})throw Error('runtime')}}).catch(e=>{{console.error(e);process.exitCode=1}});"
                    );
                    run("node", &["-e", &js], &output);
                }
            }
        }
    }
}
