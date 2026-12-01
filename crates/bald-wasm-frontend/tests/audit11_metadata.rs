#![cfg(target_os = "linux")]
//! Real clang -fPIC objects; retained metadata must remain readable by LLVM.
//! Fixtures: clang --target=wasm{32,64}-unknown-unknown -fPIC
//! -fvisibility=default -O1 -c fixtures/audit11/NAME.c -o NAME{32,64}.o.
use std::path::{Path, PathBuf};
use std::process::Command;

fn object(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}
fn link(dir: &Path, objects: &[PathBuf], args: &[&str]) -> PathBuf {
    let output = dir.join("out.wasm");
    let mut args: Vec<_> = args.iter().map(|value| (*value).to_owned()).collect();
    args.extend(objects.iter().map(|path| path.to_str().unwrap().to_owned()));
    args.extend(["-o".into(), output.to_str().unwrap().into()]);
    bald_wasm_frontend::run_impl(&args.iter().map(String::as_str).collect::<Vec<_>>(), false, None).unwrap();
    output
}
fn metadata(path: &Path) -> String {
    let output = Command::new("llvm-readobj").args(["--symbols", "--relocations"]).arg(path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}
fn symbol<'a>(text: &'a str, name: &str) -> &'a str {
    text.split("  Symbol {").find(|block| block.contains(&format!("\n    Name: {name}\n"))).unwrap()
}
fn runtime(path: &Path, javascript: &str) {
    let output = Command::new("node").args(["-e", javascript]).arg(path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn pic_import_symbols_and_entry_retention_cover_both_pointer_widths() {
    for (wide, bytes) in [
        (false, include_bytes!("fixtures/audit11/value32.o").as_slice()),
        (true, include_bytes!("fixtures/audit11/value64.o").as_slice()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let input = object(dir.path(), "value.o", bytes);
        for mode in ["-shared", "-pie"] {
            let mut args = vec!["--experimental-pic", mode, "--emit-relocs", "--export=get"];
            if wide {
                args.push("-mwasm64");
            }
            if mode == "-pie" {
                args.push("--no-entry");
            }
            let output = link(dir.path(), std::slice::from_ref(&input), &args);
            let text = metadata(&output);
            let names: Vec<_> = text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).collect();
            for base in ["__memory_base", "__table_base"] {
                assert_eq!(names.iter().filter(|&&name| name == base).count(), 1, "{text}");
            }
            assert_eq!(names.contains(&"__wasm_call_ctors"), mode == "-shared", "{text}");
            if mode == "-shared" {
                assert!(symbol(&text, "__wasm_call_ctors").contains("Flags [ (0x0)"), "{text}");
            }
        }
        let mut args = vec!["--entry=__wasm_call_ctors", "--export=get", "--emit-relocs"];
        if wide {
            args.push("-mwasm64");
        }
        let text = metadata(&link(dir.path(), std::slice::from_ref(&input), &args));
        assert!(symbol(&text, "__wasm_call_ctors").contains("Flags [ (0x0)"), "{text}");
        let mut args = vec!["--no-entry", "--export=__wasm_call_ctors", "--emit-relocs"];
        if wide {
            args.push("-mwasm64");
        }
        let text = metadata(&link(dir.path(), std::slice::from_ref(&input), &args));
        assert!(symbol(&text, "__wasm_call_ctors").contains("Flags [ (0x4)"), "{text}");
        let mut args = vec!["--no-entry", "--export-all", "--emit-relocs"];
        if wide {
            args.push("-mwasm64");
        }
        assert!(!metadata(&link(dir.path(), &[input], &args)).contains("Name: __wasm_call_ctors"));
    }
}

#[test]
fn got_only_function_data_addresses_keep_local_relocations_and_execute() {
    for (wide, bytes) in [
        (false, include_bytes!("fixtures/audit11/pointers32.o").as_slice()),
        (true, include_bytes!("fixtures/audit11/pointers64.o").as_slice()),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let input = object(dir.path(), "pointers.o", bytes);
        for pic in [false, true] {
            let mut args = vec!["--emit-relocs", "--unresolved-symbols=import-dynamic", "--export=handlers"];
            if pic {
                args.extend(["--experimental-pic", "-shared"]);
            } else {
                args.push("--no-entry");
            }
            if wide {
                args.push("-mwasm64");
            }
            let output = link(dir.path(), std::slice::from_ref(&input), &args);
            let text = metadata(&output);
            let local = format!("R_WASM_TABLE_INDEX_I{} local", if wide { 64 } else { 32 });
            assert!(text.contains(&local), "{text}");
            if pic {
                assert!(
                    !text.lines().any(|line| line.contains("R_WASM_TABLE_INDEX_") && line.ends_with(" ext")),
                    "{text}"
                );
                assert!(text.contains("Name: ext\n    Type: GLOBAL"), "{text}");
            } else {
                assert!(
                    text.lines().any(|line| line.contains("R_WASM_TABLE_INDEX_") && line.ends_with(" ext")),
                    "{text}"
                );
                assert!(text.contains("Name: ext\n    Type: FUNCTION"), "{text}");
            }
            if pic && !wide {
                runtime(
                    &output,
                    r#"
const fs=require('fs');
const memory=new WebAssembly.Memory({initial:2});
const table=new WebAssembly.Table({initial:64,element:'anyfunc'});
const global=(value,mutable=false)=>new WebAssembly.Global({value:'i32',mutable},value);
WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{
 env:{memory,__indirect_function_table:table,__memory_base:global(1024),__table_base:global(1),__stack_pointer:global(65536,true)},
 'GOT.func':{ext:global(17,true)}
}).then(({instance:i})=>{
 i.exports.__wasm_apply_data_relocs();
 const values=new Uint32Array(memory.buffer,1024+i.exports.handlers.value,2);
 if(values[0]!==17||values[1]!==1)throw Error(`function addresses ${values}`);
}).catch(e=>{console.error(e);process.exitCode=1});
"#,
                );
            }
        }
    }
}

#[test]
fn weak_stub_got_names_follow_the_stub_but_definitions_keep_their_name() {
    for (wide, weak_bytes, definition_bytes) in [
        (
            false,
            include_bytes!("fixtures/audit11/weak32.o").as_slice(),
            include_bytes!("fixtures/audit11/definition32.o").as_slice(),
        ),
        (
            true,
            include_bytes!("fixtures/audit11/weak64.o").as_slice(),
            include_bytes!("fixtures/audit11/definition64.o").as_slice(),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let weak = object(dir.path(), "weak.o", weak_bytes);
        let definition = object(dir.path(), "definition.o", definition_bytes);
        for defined in [false, true] {
            let mut inputs = vec![weak.clone()];
            if defined {
                inputs.push(definition.clone());
            }
            let mut args = vec!["--no-entry", "--export=run", "--export=addr"];
            if wide {
                args.push("-mwasm64");
            }
            let output = link(dir.path(), &inputs, &args);
            let bytes = std::fs::read(&output).unwrap();
            let name = if defined {
                b"GOT.func.internal.hook".as_slice()
            } else {
                b"GOT.func.internal.undefined_weak:hook".as_slice()
            };
            assert!(bytes.windows(name.len()).any(|window| window == name));
            if !wide {
                runtime(
                    &output,
                    if defined {
                        "const fs=require('fs');WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance:i})=>{if(i.exports.run(4)!==15||i.exports.addr()===0)process.exitCode=1;});"
                    } else {
                        "const fs=require('fs');WebAssembly.instantiate(fs.readFileSync(process.argv[1]),{}).then(({instance:i})=>{if(i.exports.run(4)!==-1||i.exports.addr()!==0)process.exitCode=1;});"
                    },
                );
            }
        }
        let mut args = vec!["--no-entry", "--export=addr"];
        if wide {
            args.push("-mwasm64");
        }
        let bytes = std::fs::read(link(dir.path(), &[weak], &args)).unwrap();
        let name = b"GOT.func.internal.undefined_weak:hook";
        assert!(bytes.windows(name.len()).any(|window| window == name));
    }
}
