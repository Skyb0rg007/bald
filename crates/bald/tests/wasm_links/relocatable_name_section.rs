#![cfg(target_os = "linux")]
//! wasm `-r` keeps a weak function body whose name another object's strong
//! definition won; wasm-ld still names that body in the name section, after
//! its own object's symbol.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_wasm_reader::function_names;
use std::process::Command;

#[test]
fn wasm_relocatable_names_every_function() {
    let t = TestDir::new();
    let dir = t.dir.path();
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
