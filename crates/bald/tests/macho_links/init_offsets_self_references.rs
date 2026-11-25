//! Converted constructor tables reject references to their own symbols.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::PathBuf;
use std::process::{Command, Output};

fn object(t: &Md, arch: &str, name: &str, refer: bool) -> PathBuf {
    let ret = if arch == "arm64" { "ret" } else { "retq" };
    let table = format!("_table_{name}");
    let reference = if refer { format!(".data\n.p2align 3\n_use_{name}: .quad {table}\n") } else { String::new() };
    t.cc_for(
        &format!("{arch}-apple-macos14"),
        &format!("{name}.s"),
        &format!(
            ".text\n.globl _ctor_{name},{table}\n_ctor_{name}: {ret}\n\
             .section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n{table}: .quad _ctor_{name}\n\
             {reference}.subsections_via_symbols\n"
        ),
    )
}

fn link(t: &Md, arch: &str, inputs: &[PathBuf]) -> Output {
    Command::new(bald_executable())
        .args(["--no-fork", "-dylib", "-arch", arch, "-platform_version", "macos", "14", "14", "-install_name", "/t"])
        .args(["-init_offsets", "-o"])
        .arg(t.path("out.dylib"))
        .args(inputs)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
}

#[test]
fn table_symbols_link_unless_referenced() {
    if !have_tools() {
        eprintln!("skipping: Mach-O compiler or LLVM tools unavailable");
        return;
    }
    for arch in ["arm64", "x86_64"] {
        let t = Md::new();
        let quiet = object(&t, arch, "quiet", false);
        let used = object(&t, arch, "used", true);
        let other = object(&t, arch, "other", true);
        assert_success(&link(&t, arch, std::slice::from_ref(&quiet)), "unreferenced table symbol");
        let output = link(&t, arch, &[quiet, used, other]);
        assert!(!output.status.success(), "{arch}: referenced table symbol linked");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("cannot reference _table_used defined in __mod_init_func when -init_offsets is used"),
            "{arch}: {stderr}"
        );
    }
}
