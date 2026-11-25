//! References into sections a final link drops, TLS-ness disagreements
//! between COMMON symbols, and what a shared library may bind to.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}
/// GNU as, which alone spells a TLS COMMON (`.tls_common`).
fn gas_object(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let obj = src.with_extension("o");
    let out = Command::new("as").arg(&src).arg("-o").arg(&obj).output().unwrap();
    success(&out);
    obj
}
fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    link_to(t, lld, "image", inputs, flags)
}
fn link_to(t: &TestDir, lld: bool, output: &str, inputs: &[&Path], flags: &[&str]) -> Output {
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
        .arg(t.path(output))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}
fn success(out: &Output) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}
fn failure(out: &Output, text: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "linked; expected `{text}`");
    assert!(stderr.contains(text), "expected `{text}` in:\n{stderr}");
}

const START: &str = ".globl _start\n.text\n_start: ret\n";

/// GNU ld and lld drop a section `/DISCARD/` removes, or an allocated
/// SHF_EXCLUDE one, with its relocations: what only it references need not
/// be defined, NOLOAD or not.
#[test]
fn references_from_discarded_sections_need_no_definition() {
    let t = TestDir::new();
    let discarded = object(
        &t,
        "d.s",
        &format!("{START}.section .foo,\"a\"\n.quad undef_sym\n.section .bar,\"ae\"\n.quad undef2\n"),
    );
    std::fs::write(t.path("d.ld"), "SECTIONS { .text : { *(.text) } /DISCARD/ : { *(.foo) } }\n").unwrap();
    let script = t.path("d.ld");
    let script = script.to_str().unwrap();
    for lld in [false, true] {
        success(&link(&t, lld, &[&discarded], &["-T", script]));
    }
    let excluded = object(&t, "e.s", &format!("{START}.section .bar,\"ae\"\n.quad undef2\n"));
    for lld in [false, true] {
        success(&link(&t, lld, &[&excluded], &[]));
    }
}

/// A TLS COMMON and a plain COMMON of one name disagree, in either order,
/// as do a TLS definition and a plain COMMON.
#[test]
fn tls_and_plain_commons_mismatch() {
    if !cfg!(target_arch = "x86_64") || !available("as") {
        return;
    }
    let t = TestDir::new();
    let tls_common = gas_object(&t, "tc.s", &format!("{START}.tls_common x,4,4\n"));
    let common = object(&t, "c.s", ".comm x,4,4\n");
    let start = object(&t, "s.s", START);
    let tls = object(&t, "td.s", ".section .tbss,\"awT\",@nobits\n.globl x\n.type x,@object\nx: .zero 4\n");
    let orders: [&[&Path]; 4] =
        [&[&tls_common, &common], &[&common, &tls_common], &[&start, &common, &tls], &[&start, &tls, &common]];
    for inputs in orders {
        for lld in [false, true] {
            failure(&link(&t, lld, inputs, &[]), "mismatches non-TLS");
        }
    }
    // Two TLS COMMONs agree.
    let tls_common2 = gas_object(&t, "tc2.s", ".tls_common x,8,8\n");
    success(&link(&t, false, &[&tls_common, &tls_common2], &[]));
    // A TLS COMMON's symbol needs no section index without a symbol table.
    success(&link(&t, false, &[&tls_common], &["-s"]));
}

/// A global defined in a section the final link drops has no address: GNU
/// ld and lld refuse a reference to it. lld places `.gnu.warning.*`.
#[test]
fn definitions_in_dropped_sections_are_refused() {
    let t = TestDir::new();
    let main = object(&t, "m.s", ".globl _start\n.text\n_start: lea foo(%rip),%rax\n");
    let define =
        |name: &str, section: &str| object(&t, name, &format!(".section {section}\n.globl foo\nfoo: .byte 1\n"));
    for (name, section) in
        [("e.s", ".xx,\"e\""), ("gs.s", ".note.GNU-stack,\"\",@progbits"), ("lto.s", ".gnu.lto_main,\"\"")]
    {
        let definition = define(name, section);
        for lld in [false, true] {
            let output = link(&t, lld, &[&main, &definition], &[]);
            // Excluded definitions are removed before binding, so this can be
            // diagnosed either as an undefined name or a discarded definition.
            failure(&output, "foo");
            assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
        }
    }
    let warning = define("gw.s", ".gnu.warning.bar,\"\"");
    failure(&link(&t, false, &[&main, &warning], &[]), "defined in discarded section `.gnu.warning.bar'");
    success(&link(&t, true, &[&main, &warning], &[]));
    // Debug sections stay: a definition there keeps its address.
    let debug = define("dbg.s", ".debug_foo,\"\"");
    success(&link(&t, false, &[&main, &debug], &[]));
}

/// GNU ld refuses a shared library's reference to a definition the version
/// script makes local, even under --allow-shlib-undefined.
#[test]
fn version_script_local_referenced_by_shared_library() {
    let t = TestDir::new();
    let library = object(&t, "lib.s", ".text\n.globl libf\nlibf: call foo@PLT\nret\n");
    success(&link_to(&t, false, "libl.so", &[&library], &["-shared"]));
    let main = object(&t, "m.s", ".text\n.globl main,foo,_start\n_start: call libf@PLT\nmain: ret\nfoo: ret\n");
    std::fs::write(t.path("v.map"), "{ global: main; _start; local: *; };\n").unwrap();
    std::fs::write(t.path("v2.map"), "{ global: main; _start; foo; local: *; };\n").unwrap();
    let so = t.path("libl.so");
    let local = format!("--version-script={}", t.path("v.map").display());
    let exported = format!("--version-script={}", t.path("v2.map").display());
    for extra in [&[][..], &["--allow-shlib-undefined"][..]] {
        let flags: Vec<&str> = [local.as_str()].into_iter().chain(extra.iter().copied()).collect();
        failure(&link(&t, false, &[&main, &so], &flags), "local symbol `foo' in");
    }
    success(&link(&t, false, &[&main, &so], &[exported.as_str()]));
}

/// ld.lld gives an STT_TLS symbol no value without a TLS segment and
/// refuses the link; GNU ld does not.
#[test]
fn lld_refuses_tls_symbols_without_tls_segment() {
    let t = TestDir::new();
    let global = object(&t, "g.s", &format!("{START}.data\n.globl x\n.type x,@tls_object\nx: .long 1\n"));
    let local = object(&t, "l.s", &format!("{START}.data\n.type y,@tls_object\ny: .long 1\n"));
    for input in [&global, &local] {
        failure(&link(&t, true, &[input], &[]), "has an STT_TLS symbol but doesn't have an SHF_TLS section");
        success(&link(&t, false, &[input], &[]));
        // Nothing asks for the value without a symbol table.
        success(&link(&t, true, &[input], &["-s"]));
    }
    let tls = object(&t, "t.s", ".section .tdata,\"awT\"\n.globl w\nw: .long 2\n");
    success(&link(&t, true, &[&global, &tls], &[]));
    success(&link(&t, true, &[&local, &tls], &[]));
    let absolute = object(&t, "a.s", &format!("{START}.globl z\n.type z,@tls_object\nz = 5\n"));
    success(&link(&t, true, &[&absolute], &[]));
}

#[test]
fn absolute_tls_offsets_stay_the_same_in_both_symbol_tables() {
    let t = TestDir::new();
    let input = object(
        &t,
        "offsets.s",
        ".section .tdata,\"awT\",@progbits\n.zero 8\n\
         .globl slot\n.type slot,@tls_object\n.set slot,4\n\
         .type local_slot,@tls_object\n.set local_slot,5\n",
    );
    for personality in ["--personality=gnu", "--personality=lld"] {
        success(&link(&t, false, &[&input], &["-shared", personality]));
        for (flag, expected) in [("--dyn-syms", &[("slot", 4)][..]), ("--syms", &[("slot", 4), ("local_slot", 5)])] {
            let output = Command::new("readelf").args([flag, "-W"]).arg(t.path("image")).output().unwrap();
            success(&output);
            let table = String::from_utf8_lossy(&output.stdout);
            for &(name, value) in expected {
                let rows: Vec<_> = table.lines().filter(|line| line.split_whitespace().last() == Some(name)).collect();
                assert!(!rows.is_empty(), "{personality}: missing {name}\n{table}");
                for row in rows {
                    let columns: Vec<_> = row.split_whitespace().collect();
                    assert_eq!(u64::from_str_radix(columns[1], 16).unwrap(), value, "{personality}: {row}");
                    assert_eq!((columns[3], columns[6]), ("TLS", "ABS"), "{row}");
                }
            }
        }
    }
}
