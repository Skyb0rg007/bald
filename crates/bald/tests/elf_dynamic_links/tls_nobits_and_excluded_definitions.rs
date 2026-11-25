//! Several NOBITS TLS sections, definitions in allocated SHF_EXCLUDE sections
//! and ld.lld's GNU_STACK default.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}
fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}
fn success(out: &Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
/// The address of `name` in the image's section headers.
fn section_address(sections: &str, name: &str) -> u64 {
    let line = sections
        .lines()
        .find(|line| line.split_whitespace().any(|word| word == name))
        .unwrap_or_else(|| panic!("{name} missing:\n{sections}"));
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words.iter().position(|word| *word == name).unwrap();
    u64::from_str_radix(words[at + 2], 16).unwrap()
}

#[test]
fn tls_nobits_sections_do_not_overlap() {
    let t = TestDir::new();
    let tt = object(
        &t,
        "tt.s",
        r#".section .tbssA,"awT",@nobits
.p2align 4
.globl ta
ta: .zero 16
.section .tbssB,"awT",@nobits
.p2align 3
.globl tb
tb: .zero 24
.section .tbssC,"awT",@nobits
.globl tc
tc: .zero 8
.section .tdataX,"awT",@progbits
.globl tx
tx: .quad 0x99
.section .note.GNU-stack,"",@progbits
"#,
    );
    let out = link(&t, true, &[&tt], &["-e", "0"]);
    success(&out);
    let sections = readelf_stdout(&["-SW"], &t.path("image"));
    let tdata = section_address(&sections, ".tdataX");
    let offsets: Vec<u64> =
        [".tbssA", ".tbssB", ".tbssC"].iter().map(|name| section_address(&sections, name) - tdata).collect();
    assert_eq!(offsets, [0x10, 0x20, 0x38], "{sections}");
    let segments = readelf_stdout(&["-lW"], &t.path("image"));
    let tls = segments.lines().find(|line| line.trim_start().starts_with("TLS")).unwrap();
    assert_eq!(tls.split_whitespace().nth(5), Some("0x000040"), "{segments}");
}

#[test]
fn reference_to_an_excluded_definition_is_an_error() {
    let t = TestDir::new();
    let ex = object(
        &t,
        "ex.s",
        r#".globl _start
_start: movq exv(%rip), %rax
.section .exs,"ae",@progbits
.globl exv
exv: .quad 5
.section .note.GNU-stack,"",@progbits
"#,
    );
    for lld in [false, true] {
        let out = link(&t, lld, &[&ex], &[]);
        assert!(!out.status.success(), "lld mode {lld}: linked");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("exv"), "{stderr}");
        // A relocatable link keeps the section and its definition.
        success(&link(&t, lld, &[&ex], &["-r"]));
    }
}

#[test]
fn lld_shared_excluded_definition_becomes_an_import() {
    let t = TestDir::new();
    let input = object(
        &t,
        "import.s",
        ".text\n.globl read_exv\nread_exv: mov exv@GOTPCREL(%rip), %rax\nret\n\
         .section .exs,\"ae\",@progbits\n.globl exv\nexv: .quad 42\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    // The ordinary final-link diagnostic remains authoritative for GNU and
    // for an LLD shared link that forbids undefined symbols.
    for (lld, flags) in [(false, &["-shared"][..]), (true, &["-shared", "--no-undefined"])] {
        let out = link(&t, lld, &[&input], flags);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("discarded section"));
    }
    success(&link(&t, true, &[&input], &["-shared"]));
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("image"));
    let imported = symbols.lines().find(|line| line.split_whitespace().last() == Some("exv")).unwrap();
    assert!(imported.split_whitespace().any(|word| word == "UND"), "{symbols}");
    let relocations = readelf_stdout(&["-rW"], &t.path("image"));
    assert!(relocations.contains("R_X86_64_GLOB_DAT"), "{relocations}");
    assert!(relocations.contains("exv"), "{relocations}");
}

#[test]
fn ld_lld_requires_explicit_executable_stack_permission() {
    let t = TestDir::new();
    let xs = object(&t, "xs.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"x\",@progbits\n");
    let stack = |lld: bool, flags: &[&str]| {
        success(&link(&t, lld, &[&xs], flags));
        let segments = readelf_stdout(&["-lW"], &t.path("image"));
        let line = segments.lines().find(|line| line.trim_start().starts_with("GNU_STACK"))?.to_owned();
        Some(line.split_whitespace().nth(6).unwrap().to_owned())
    };
    let denied = link(&t, true, &[&xs], &["--fatal-warnings"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("requires an executable stack"));
    assert_eq!(stack(true, &["-z", "execstack"]).as_deref(), Some("RWE"));
    assert_eq!(stack(false, &[]).as_deref(), Some("RWE"));
    // The last of -z execstack and -z nognustack wins in ld.lld.
    let late = ["-z", "nognustack", "-z", "execstack"];
    assert_eq!(stack(true, &late).as_deref(), Some("RWE"));
    assert!(!link(&t, true, &[&xs], &["-z", "execstack", "-z", "nognustack"]).status.success());
    let clean = object(&t, "clean.s", ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n");
    success(&link(&t, true, &[&clean], &["-z", "execstack", "-z", "nognustack"]));
    assert!(!readelf_stdout(&["-lW"], &t.path("image")).contains("GNU_STACK"));
    // GNU ld ignores -z nognustack, with a warning.
    let out = link(&t, false, &[&xs], &["-z", "nognustack", "-z", "noexecstack"]);
    success(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("-z nognustack ignored"));
    let segments = readelf_stdout(&["-lW"], &t.path("image"));
    assert!(segments.contains("GNU_STACK"), "{segments}");
    // Nor has ld.lld GNU ld's warning about an RWX LOAD.
    let rwx = object(
        &t,
        "rwx.s",
        ".globl _start\n_start: ret\n.section .rwx,\"awx\",@progbits\n.quad 1\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    success(&link(&t, true, &[&rwx], &["--fatal-warnings"]));
    assert!(!link(&t, false, &[&rwx], &["--fatal-warnings"]).status.success());
}
