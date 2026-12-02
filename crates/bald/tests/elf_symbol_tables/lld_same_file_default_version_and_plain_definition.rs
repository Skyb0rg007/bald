#![cfg(target_os = "linux")]
//! LLD 23 checks no object's definitions against its own (`postParse`):
//! plain `foo` and `.symver f2,foo@@V2` in one object link, `foo@@V2`
//! taking `foo`, even when the version script assigns `foo` to `V2`. The
//! same pair split across two objects is a duplicate.

use crate::support::Dir;

#[test]
fn lld_same_file_default_version_and_plain_definition_link() {
    let d = Dir::new("bald-lld-symver-same");
    d.assemble("b", ".text\n.globl foo, f2\nfoo: ret\nf2: nop\nret\n.symver f2, foo@@V2\n");
    d.assemble("c1", ".text\n.globl foo\nfoo: ret\n");
    d.assemble("c2", ".text\n.globl f2\nf2: nop\nret\n.symver f2, foo@@V2\n");
    d.write("v.map", "V2 { global: foo; };\n");
    let link = |inputs: &[&str]| {
        d.bald(&[&["-flavor", "ld.lld", "-shared", "--version-script=v.map", "-o", "out.so"][..], inputs].concat())
    };
    let out = link(&["b.o"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = link(&["c1.o", "c2.o"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate symbol: foo@@V2"), "{out:?}");
}
