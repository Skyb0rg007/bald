//! ARM64 optimization and branch-range regressions, checked without a macOS SDK.
use bald_test_support_macho::image::{le32, read_at_vmaddr};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, ld64, sym_addr};
use std::process::Command;

#[test]
fn store_hints_preserve_an_address_that_is_also_the_stored_value() {
    if !have_tools() {
        eprintln!("skipping: arm64 Mach-O tools unavailable");
        return;
    }
    let t = Md::new();
    let mut source = String::from(".text\n.globl _main\n_main: ret\n");
    let stores = [
        ("b", "strb w8"),
        ("h", "strh w8"),
        ("w", "str w8"),
        ("x", "str x8"),
        ("d", "str d8"),
        ("q", "str q8"),
    ];
    for (name, instruction) in stores {
        source.push_str(&format!(
            ".p2align 2\n.globl _store_{name}\n_store_{name}:\n\
             Lpage_{name}: adrp x8,_target@PAGE\n\
             Ladd_{name}: add x8,x8,_target@PAGEOFF\n\
             Lstore_{name}: {instruction},[x8]\nret\n\
             .loh AdrpAddStr Lpage_{name},Ladd_{name},Lstore_{name}\n"
        ));
    }
    source.push_str(".globl _store_aligned\n_store_aligned:\n\
        Lpage_aligned: adrp x8,_aligned@PAGE\n\
        Ladd_aligned: add x8,x8,_aligned@PAGEOFF\n\
        Lstore_aligned: str x8,[x8]\nret\n\
        .loh AdrpAddStr Lpage_aligned,Ladd_aligned,Lstore_aligned\n\
        .data\n.p2align 12\n.globl _aligned\n_aligned: .space 16\n.globl _target\n_target: .space 16\n");
    let object = t.cc("stores.s", &source);
    let image = t.link_to_ok(
        "stores",
        &[&object],
        &["--no-fork", "-static", "-e", "_main"],
    );
    let bytes = std::fs::read(&image).unwrap();
    let reference = t.path("reference");
    let linked = Command::new(ld64())
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-o",
        ])
        .arg(&reference)
        .arg(&object)
        .output()
        .unwrap();
    assert_success(&linked, "reference Mach-O link");
    let reference_bytes = std::fs::read(&reference).unwrap();
    for name in ["b", "h", "w", "x"] {
        for (path, image) in [(&image, &bytes), (&reference, &reference_bytes)] {
            let at = sym_addr(path, &format!("_store_{name}"));
            let instructions = read_at_vmaddr(image, at, 12).unwrap();
            assert_eq!(
                le32(&instructions, 4) & 0xffc0_0000,
                0x9100_0000,
                "{name}: removed the ADD defining the stored value"
            );
            assert_eq!(
                (le32(&instructions, 8) >> 10) & 0xfff,
                0,
                "{name}: changed the store offset"
            );
        }
    }
    // D8/Q8 are different registers from X8, so those safe folds must survive.
    for name in ["d", "q", "aligned"] {
        let at = sym_addr(&image, &format!("_store_{name}"));
        let instructions = read_at_vmaddr(&bytes, at, 12).unwrap();
        assert_eq!(le32(&instructions, 4), 0xd503_201f);
    }
}

#[test]
fn a_forward_thunk_cannot_wrap_its_adrp_page_displacement() {
    if !have_tools() {
        eprintln!("skipping: arm64 Mach-O tools unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc(
        "boundary.s",
        r#"
.text
.p2align 12
.globl _main
_main:
bl _far
ret
.space 4084
.zerofill __DATA,__bss,_gap,0xffffc000
.section __FAR,__text,regular,pure_instructions
.space 0x1ff8
.globl _far
_far: ret
"#,
    );
    let (_, output) = t.link(&[&object], &["--no-fork", "-static", "-e", "_main"]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "linked a thunk that jumps 8 GiB before its target"
    );
    assert!(
        error.contains("thunk") && error.contains("reach"),
        "{error}"
    );
}
