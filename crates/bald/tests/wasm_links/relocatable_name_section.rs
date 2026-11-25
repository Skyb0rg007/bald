#![cfg(target_os = "linux")]
//! wasm `-r` keeps a weak function body whose name another object's strong
//! definition won; wasm-ld still names that body in the name section, after
//! its own object's symbol.

use bald_test_support_base::bald_executable;
use std::process::Command;

fn uleb(bytes: &[u8], at: &mut usize) -> u64 {
    let (mut value, mut shift) = (0u64, 0);
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

/// The function names of a module's name section, by index.
fn function_names(module: &[u8]) -> Vec<(u64, String)> {
    let mut at = 8;
    while at < module.len() {
        let id = module[at];
        at += 1;
        let size = uleb(module, &mut at) as usize;
        let end = at + size;
        if id == 0 {
            let mut inner = at;
            let length = uleb(module, &mut inner) as usize;
            if &module[inner..inner + length] == b"name" {
                inner += length;
                while inner < end {
                    let kind = module[inner];
                    inner += 1;
                    let length = uleb(module, &mut inner) as usize;
                    if kind == 1 {
                        let mut entry = inner;
                        let count = uleb(module, &mut entry);
                        return (0..count)
                            .map(|_| {
                                let index = uleb(module, &mut entry);
                                let length = uleb(module, &mut entry) as usize;
                                entry += length;
                                (index, String::from_utf8_lossy(&module[entry - length..entry]).into_owned())
                            })
                            .collect();
                    }
                    inner += length;
                }
            }
        }
        at = end;
    }
    Vec::new()
}

#[test]
fn wasm_relocatable_names_every_function() {
    let dir = std::env::temp_dir().join(format!("bald-wasm-r-names-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("t.c"),
        "__attribute__((weak)) int wk(void) { return 1; }\nint use(void) { return wk(); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("u.c"), "int wk(void) { return 2; }\n").unwrap();
    for name in ["t", "u"] {
        let cc = Command::new("clang")
            .current_dir(&dir)
            .args(["--target=wasm32", "-O1", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")])
            .status();
        if !cc.is_ok_and(|status| status.success()) {
            eprintln!("skipping: clang cannot target wasm32");
            return;
        }
    }
    let out = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-flavor", "wasm", "-r", "t.o", "u.o", "-o", "r.o"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let names = function_names(&std::fs::read(dir.join("r.o")).unwrap());
    assert_eq!(names.iter().filter(|(_, name)| name == "wk").count(), 2, "{names:?}");
}
