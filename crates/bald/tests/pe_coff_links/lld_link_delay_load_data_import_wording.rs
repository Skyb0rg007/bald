//! lld-link refuses to delay-load a data import in its own words, naming
//! the import library's member: "cannot delay-load k.lib(k.dll) due to
//! import of data: __declspec(dllimport) dv".
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

#[test]
fn lld_link_refuses_delay_loading_data_in_its_words() {
    if !tools() {
        return;
    }
    let t = P::new();
    std::fs::write(t.path("k.def"), "LIBRARY k.dll\nEXPORTS\ndv DATA\nfn\n").unwrap();
    let lib =
        Command::new("llvm-lib").current_dir(t.dir.path()).args(["/def:k.def", "/machine:x64", "/out:k.lib"]).output();
    assert!(lib.unwrap().status.success());
    std::fs::write(
        t.path("a.s"),
        ".text\n.globl start\nstart: movq __imp_dv(%rip), %rax\ncallq *__imp_fn(%rip)\nret\n",
    )
    .unwrap();
    // lld-link 23 needs the delay-load helper before it checks the imports.
    std::fs::write(t.path("dh.s"), ".text\n.globl __delayLoadHelper2\n__delayLoadHelper2: ret\n").unwrap();
    for name in ["a", "dh"] {
        let mc = Command::new("llvm-mc")
            .current_dir(t.dir.path())
            .args(["-filetype=obj", "-triple", "x86_64-pc-windows-msvc", &format!("{name}.s")])
            .args(["-o", &format!("{name}.obj")])
            .output();
        assert!(mc.unwrap().status.success());
    }
    let out = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args([
            "-flavor",
            "link",
            "--no-fork",
            "/entry:start",
            "/subsystem:console",
            "/nodefaultlib",
            "a.obj",
            "dh.obj",
            "k.lib",
        ])
        .args(["/delayload:k.dll", "/out:out.exe"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("cannot delay-load k.lib(k.dll) due to import of data: __declspec(dllimport) dv"),
        "{stderr}"
    );
}
