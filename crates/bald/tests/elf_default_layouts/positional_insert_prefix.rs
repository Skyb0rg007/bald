#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_host_tools::host_ld;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

fn allocated_sections(path: &Path) -> Vec<Vec<String>> {
    let output = Command::new("readelf").args(["-SW"]).arg(path).output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (_, row) = line.split_once(']')?;
            let fields: Vec<_> = row.split_whitespace().collect();
            (fields.len() == 10 && fields[6].contains('A') && fields[4] != "000000")
                .then(|| [0, 1, 2, 4, 6, 9].map(|index| fields[index].to_owned()).to_vec())
        })
        .collect()
}
fn symbol_addresses(path: &Path) -> BTreeMap<String, String> {
    let output = Command::new("readelf").args(["-sW"]).arg(path).output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() == 8 && ["_start", "foo", "bar", "baz", "datum"].contains(&fields[7]))
                .then(|| (fields[7].to_owned(), fields[1].to_owned()))
        })
        .collect()
}

#[test]
fn positional_insert_prefixes_match_gnu_with_a_default_or_explicit_layout() {
    if !["llvm-mc", "readelf", "ld"]
        .iter()
        .all(|tool| Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()))
    {
        eprintln!("skipping: llvm-mc, readelf or GNU ld missing");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    bald_test_support_base::stage_bfd_linker(bald_bfd_executable(), dir.join("ld")).unwrap();
    for (name, source) in [
        ("base.ld", "SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } }"),
        ("first.ld", "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo;"),
        ("later.ld", "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;"),
        ("third.ld", "SECTIONS { .baz : { *(.baz) } } INSERT AFTER .text;"),
        ("middle.ld", "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .baz;"),
        (
            "input.s",
            ".text\n.globl _start,foo,bar,baz,datum\n_start: ret\n.data\ndatum: .quad 1\n.section .foo,\"aw\"\nfoo: .quad 2\n.section .bar,\"a\"\nbar: .byte 3\n.section .baz,\"a\"\nbaz: .byte 4\n.section .note.GNU-stack,\"\",@progbits\n",
        ),
    ] {
        std::fs::write(dir.join(name), source).unwrap();
    }
    let assembly = Command::new("llvm-mc")
        .current_dir(dir)
        .args(["-filetype=obj", "-triple=x86_64-linux-gnu", "input.s", "-o", "input.o"])
        .output()
        .unwrap();
    assert!(assembly.status.success(), "{}", String::from_utf8_lossy(&assembly.stderr));
    for args in [
        &["first.ld"][..],
        &["later.ld"][..],
        &["first.ld", "later.ld"][..],
        &["later.ld", "first.ld"][..],
        &["-T", "base.ld", "later.ld"][..],
        &["-T", "base.ld", "first.ld", "later.ld"][..],
        &["first.ld", "later.ld", "-T", "base.ld"][..],
        &["first.ld", "middle.ld", "third.ld"][..],
    ] {
        let mut expected = None;
        for (arm, driver) in [("gnu", host_ld()), ("bald", dir.join("ld"))] {
            let out = Command::new(driver)
                .current_dir(dir)
                .args(args)
                .args(["input.o", "-o", arm])
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            let result = if out.status.success() {
                Ok((allocated_sections(&dir.join(arm)), symbol_addresses(&dir.join(arm))))
            } else {
                assert!(
                    String::from_utf8_lossy(&out.stderr).contains("not found for insert"),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
                Err(())
            };
            if let Some(expected) = &expected {
                assert_eq!(&result, expected, "{args:?}");
            } else {
                expected = Some(result);
            }
        }
    }
}
