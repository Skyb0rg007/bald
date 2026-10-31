#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use std::process::Command;

fn link(t: &TestDir, lld: bool, flags: &[&str]) {
    let program = if lld {
        let path = t.path("ld.lld");
        if !path.exists() {
            std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        }
        path
    } else {
        bald_executable()
    };
    let out = Command::new(program)
        .current_dir(t.path(""))
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o", "out"])
        .args(flags)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn partial_private_flags_follow_first_input_even_when_empty() {
    let t = TestDir::new();
    for (first, second, expected) in [
        ("a", "ae", "A"),
        ("ae", "a", "AE"),
        ("a", "aR", "A"),
        ("aR", "a", "AR"),
        ("", "e", ""),
    ] {
        clang_object(
            &t.path("x.s"),
            &format!(
                ".section .s1,\"{first}\",@progbits\n.section .s2,\"{second}\",@progbits\n.byte 1\n"
            ),
            &["--target=x86_64-linux-gnu"],
        );
        std::fs::write(t.path("r.ld"), "SECTIONS { .merged : { *(.s1) *(.s2) } }").unwrap();
        link(&t, false, &["-r", "-T", "r.ld", "x.o"]);
        let text = readelf_stdout(&["-SW"], &t.path("out"));
        let row = text.lines().find(|l| l.contains(".merged ")).unwrap();
        let cols: Vec<_> = row.split_whitespace().collect();
        // Flags sit between entry size and link/info/alignment; no flags is an empty column.
        let flags = if cols[cols.len() - 4]
            .chars()
            .all(|c| c.is_ascii_alphabetic())
        {
            cols[cols.len() - 4]
        } else {
            ""
        };
        assert_eq!(flags, expected, "{row}");
    }
}

#[test]
fn lld_remaps_driver_files_and_brands_freebsd() {
    let t = TestDir::new();
    clang_object(
        &t.path("x.s"),
        ".text\n.globl _start,foo,bar\n_start: ret\nfoo: ret\nbar: ret\n",
        &["--target=x86_64-linux-gnu"],
    );
    std::fs::write(
        t.path("new.ld"),
        "OUTPUT_FORMAT(elf64-x86-64-freebsd) SECTIONS { .text 0x700000 : { *(.text) } }",
    )
    .unwrap();
    link(
        &t,
        true,
        &[
            "x.o",
            "-T",
            "missing.ld",
            "--remap-inputs=missing.ld=new.ld",
        ],
    );
    let header = readelf_stdout(&["-h"], &t.path("out"));
    assert!(header.contains("FreeBSD"), "{header}");
    assert!(header.contains("0x700000"), "{header}");
    std::fs::write(t.path("new.map"), "V2 { global: bar; local: *; };").unwrap();
    std::fs::write(t.path("rules"), "missing.map=new.map\n").unwrap();
    link(
        &t,
        true,
        &[
            "-shared",
            "x.o",
            "--version-script=missing.map",
            "--remap-inputs-file=rules",
        ],
    );
    let symbols = readelf_stdout(&["--dyn-syms"], &t.path("out"));
    assert!(symbols.contains("bar@@V2"), "{symbols}");
    assert!(!symbols.contains("foo"), "{symbols}");
    std::fs::write(t.path("new.list"), "{ bar; };").unwrap();
    link(
        &t,
        true,
        &[
            "-pie",
            "x.o",
            "--dynamic-list=missing.list",
            "--remap-inputs=*.list=new.list",
        ],
    );
    let symbols = readelf_stdout(&["--dyn-syms"], &t.path("out"));
    assert!(symbols.contains("bar"), "{symbols}");
    assert!(!symbols.contains("foo"), "{symbols}");
}
