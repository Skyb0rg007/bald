//! lld-link applies `/aligncomm` only to a live common symbol: a `.comm`
//! copy another object's definition replaced keeps its own alignment, so
//! it does not move the data after it.
#![cfg(target_os = "linux")]

use crate::lld_link_fixture::Image;
use crate::support::assemble;
use bald_test_support_pe::pe::{P, tools};
use std::process::Command;

#[test]
fn lld_link_aligncomm_skips_a_replaced_common() {
    if !tools() {
        return;
    }
    let t = P::new();
    assemble(
        &t,
        "a",
        ".text\n.globl start\nstart:\nmovq x(%rip), %rax\nmovq y(%rip), %rax\nret\n.comm x, 4, 2\n.comm y, 4, 2\n",
    );
    assemble(&t, "b", ".data\n.globl x\nx: .quad 1\n");
    let output = Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["-flavor", "link", "--no-fork", "/entry:start", "/subsystem:console", "/nodefaultlib"])
        .args(["a.obj", "b.obj", "/aligncomm:x,12", "/out:out.exe"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let image = Image::read(&t.path("out.exe"));
    let data = image.sections.iter().find(|section| section.name.starts_with(b".data")).unwrap();
    // LLD 23: `x` from b.obj, `y` right after it; no 4 KiB-aligned dead copy.
    assert_eq!(data.size, 0x10, ".data VirtualSize");
}
