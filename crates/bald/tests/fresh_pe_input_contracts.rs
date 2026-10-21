//! Valid producer inputs and loader metadata found outside the local generators.
#![cfg(unix)]

use bald_test_support_incremental::{compile_asm, fixture};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::Path;
use std::process::{Command, Output};

fn link(dir: &Path, reference: bool, args: &[&str]) -> Output {
    let mut command = if reference {
        reference_lld(Flavor::LldLink)
    } else {
        let mut command = Command::new(bald_test_support_base::bald_executable());
        command.args(["--no-fork", "--threads=1"]);
        command
    };
    command
        .current_dir(dir)
        .args(["/dll", "/noentry", "/subsystem:console", "/out:out.dll"])
        .args(args)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap()
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn object(dir: &Path, name: &str, source: &str) {
    compile_asm(dir, "x86_64-windows-msvc", name, source);
}

#[test]
fn dash_export_has_the_same_meaning_as_slash_export() {
    let temp = fixture();
    let dir = temp.path();
    object(dir, "edit", ".text\n.globl foo,bar\nfoo:ret\nbar:ret\n");
    for reference in [true, false] {
        success(link(
            dir,
            reference,
            &["-export:foo", "/export:bar", "edit.o"],
        ));
        let exports = Command::new("llvm-readobj")
            .current_dir(dir)
            .args(["--coff-exports", "out.dll"])
            .output()
            .unwrap();
        assert!(exports.status.success());
        assert!(String::from_utf8_lossy(&exports.stdout).contains("Name: foo"));
    }
}

#[test]
fn label_class_comdat_leaders_are_object_local() {
    let temp = fixture();
    let dir = temp.path();
    object(
        dir,
        "edit",
        ".def label; .scl 6; .type 0; .endef\n.section .text,\"xr\",one_only,label\nlabel:ret\n",
    );
    std::fs::copy(dir.join("edit.o"), dir.join("second.o")).unwrap();
    for reference in [true, false] {
        success(link(dir, reference, &["/opt:noref", "edit.o", "second.o"]));
    }
}

#[test]
fn associative_initializers_can_follow_an_ordinary_section() {
    let temp = fixture();
    let dir = temp.path();
    object(
        dir,
        "edit",
        ".data\n.globl parent\nparent:.quad 42\n.section .CRT$XCU,\"dr\",associative,parent\n.quad 0x123456789abcdef0\n",
    );
    for reference in [true, false] {
        success(link(dir, reference, &["/opt:noref", "edit.o"]));
        assert!(
            std::fs::read(dir.join("out.dll"))
                .unwrap()
                .windows(8)
                .any(|bytes| bytes == 0x123456789abcdef0u64.to_le_bytes())
        );
    }
}

#[test]
fn load_configuration_size_is_read_only_from_initialized_input_bytes() {
    let temp = fixture();
    let dir = temp.path();
    for source in [
        ".section .rdata,\"dr\"\n.globl _load_config_used\n_load_config_used:.byte 3,0,0\n",
        ".bss\n.globl _load_config_used\n_load_config_used:.space 256\n",
    ] {
        object(dir, "edit", source);
        for reference in [true, false] {
            let output = link(dir, reference, &["edit.o"]);
            assert!(
                !output.status.success(),
                "accepted an invalid load configuration: {source}"
            );
        }
    }
    object(
        dir,
        "edit",
        ".section .rdata,\"dr\"\n.globl _load_config_used\n_load_config_used:.long 4\n",
    );
    for reference in [true, false] {
        success(link(dir, reference, &["edit.o"]));
    }
}

#[test]
fn repeated_msvc_objects_are_linked_once() {
    let temp = fixture();
    let dir = temp.path();
    object(dir, "edit", ".text\n.globl foo\nfoo:ret\n");
    for reference in [true, false] {
        success(link(dir, reference, &["/export:foo", "edit.o", "edit.o"]));
    }
}

#[test]
fn mingw_keeps_unreachable_jump_table_relocations_to_discarded_comdats() {
    let temp = fixture();
    let dir = temp.path();
    let source = ".section .text,\"xr\",discard,foo\n.globl foo\nfoo:ret\nprivate:ret\n.section .rdata,\"dr\"\n.quad private+7\n";
    object(dir, "first", source);
    object(dir, "second", source);
    for reference in [true, false] {
        success(link(
            dir,
            reference,
            &["-lldmingw", "/opt:noref", "first.o", "second.o"],
        ));
    }
}
