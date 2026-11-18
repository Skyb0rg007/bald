#![cfg(target_os = "linux")]
//! LLD 23 checks no object's definitions against its own (`postParse`):
//! plain `foo` and `.symver f2,foo@@V2` in one object link, `foo@@V2`
//! taking `foo`, even when the version script assigns `foo` to `V2`. The
//! same pair split across two objects is a duplicate.

use bald_test_support_base::bald_executable;
use std::process::Command;

#[test]
fn lld_same_file_default_version_and_plain_definition_link() {
    let dir = std::env::temp_dir().join(format!("bald-lld-symver-same-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write("b.s", ".text\n.globl foo, f2\nfoo: ret\nf2: nop\nret\n.symver f2, foo@@V2\n");
    write("c1.s", ".text\n.globl foo\nfoo: ret\n");
    write("c2.s", ".text\n.globl f2\nf2: nop\nret\n.symver f2, foo@@V2\n");
    write("v.map", "V2 { global: foo; };\n");
    for name in ["b", "c1", "c2"] {
        let status = Command::new("as")
            .current_dir(&dir)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let link = |inputs: &[&str]| {
        Command::new(bald_executable())
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["--personality=lld", "-shared", "--version-script=v.map", "-o", "out.so"])
            .args(inputs)
            .output()
            .unwrap()
    };
    let out = link(&["b.o"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = link(&["c1.o", "c2.o"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate symbol: foo@@V2"), "{out:?}");
}
