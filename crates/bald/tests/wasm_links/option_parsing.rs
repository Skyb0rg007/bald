#![cfg(target_os = "linux")]
//! wasm-ld keeps an `=` in a joined short option's value (`-o=out.wasm`
//! names `=out.wasm`) and warns that -Bsymbolic needs -shared. bald split
//! every argument at `=` first and said nothing about -Bsymbolic.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::available;
use std::process::Command;

#[test]
fn joined_short_options_and_bsymbolic_follow_wasm_ld() {
    if !available("clang") {
        eprintln!("skipping: clang required");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("a.c"), "int foo(void) { return 1; }\n").unwrap();
    let compiled = Command::new("clang")
        .current_dir(t.dir.path())
        .args(["--target=wasm32-unknown-unknown", "-O1", "-c", "a.c", "-o", "a.o"])
        .output()
        .unwrap();
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot target wasm32");
        return;
    }
    let link = |args: &[&str]| {
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "0")
                .current_dir(t.dir.path())
                .args(["-flavor", "wasm", "--no-entry", "--export=foo", "a.o"])
                .args(args),
            "bald",
        )
    };
    link(&["-o=out.wasm"]);
    assert!(t.path("=out.wasm").exists() && !t.path("out.wasm").exists());
    let output = link(&["-Bsymbolic", "-o", "x.wasm"]);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("-Bsymbolic is only meaningful when combined with -shared")
    );
}
