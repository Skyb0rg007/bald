//! Independent native input contracts, including mixed compiler generations.
#![cfg(unix)]

use bald_test_support_incremental::{compile_asm, fixture};
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_macho::image::{le32, load_commands};
use std::path::Path;
use std::process::{Command, Output};

fn invocation(dir: &Path, reference: bool, arm: bool, platform: &str, args: &[&str]) -> Command {
    let mut command = if reference {
        reference_lld(Flavor::Ld64Lld)
    } else {
        let mut command = Command::new(bald_test_support_base::bald_executable());
        command.args(["--no-fork", "--threads=1"]);
        command
    };
    command
        .current_dir(dir)
        .args([
            "-dylib",
            "-arch",
            if arm { "arm64" } else { "x86_64" },
            "-platform_version",
            platform,
            "11",
            "11",
            "-install_name",
            "/contracts",
            "-o",
            "out.dylib",
        ])
        .args(args)
        .env("BALD_CACHE", "0");
    command
}

fn link(dir: &Path, reference: bool, arm: bool, args: &[&str]) -> Output {
    invocation(dir, reference, arm, "macos", args)
        .output()
        .unwrap()
}

fn failure(output: Output, message: &str) {
    assert!(!output.status.success(), "accepted {message}");
}

#[test]
fn tlv_relocations_require_a_thread_local_definition() {
    let temp = fixture();
    let dir = temp.path();
    for (arm, triple, code) in [
        (
            false,
            "x86_64-apple-macos11",
            "movq _foo@TLVP(%rip),%rax;ret",
        ),
        (
            true,
            "arm64-apple-macos11",
            "adrp x0,_foo@TLVPPAGE;ldr x0,[x0,_foo@TLVPPAGEOFF];ret",
        ),
    ] {
        compile_asm(
            dir,
            triple,
            "edit",
            &format!(".text\n.globl _f\n_f:{code}\n.data\n_foo:.quad 0\n"),
        );
        for reference in [true, false] {
            failure(
                link(dir, reference, arm, &["edit.o"]),
                "a TLV relocation to ordinary data",
            );
        }
    }
    // A patch sees an unchanged provider through its retained image address.
    // That address must not make ordinary data look like a TLS descriptor.
    compile_asm(
        dir,
        "x86_64-apple-macos11",
        "provider",
        ".data\n.globl _foo\n_foo:.quad 0\n.space 16384\n",
    );
    let args = ["--incremental", "--stats", "edit.o", "provider.o"];
    for (body, valid) in [("ret", true), ("movq _foo@TLVP(%rip),%rax;ret", false)] {
        compile_asm(
            dir,
            "x86_64-apple-macos11",
            "edit",
            &format!(".text\n.globl _f\n_f:{body}\n.subsections_via_symbols\n"),
        );
        let output = invocation(dir, false, false, "macos", &args)
            .env("BALD_CACHE", dir.join("tlv-cache"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            valid,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if !valid {
            assert!(String::from_utf8_lossy(&output.stderr).contains("thread-local"));
        }
    }
}

#[test]
fn objects_from_a_different_apple_platform_are_rejected() {
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "arm64-apple-ios14",
        "edit",
        ".text\n.globl _f\n_f:ret\n",
    );
    for reference in [true, false] {
        failure(
            link(dir, reference, true, &["edit.o"]),
            "an iOS object in a macOS image",
        );
    }
    compile_asm(
        dir,
        "x86_64-apple-ios14",
        "edit",
        ".text\n.globl _f\n_f:ret\n",
    );
    for reference in [true, false] {
        let output = invocation(dir, reference, false, "ios-simulator", &["edit.o"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        failure(
            invocation(dir, reference, false, "watchos-simulator", &["edit.o"])
                .output()
                .unwrap(),
            "an iOS object in watchOS simulator output",
        );
    }
}

#[test]
fn incremental_edits_recheck_the_objects_platform() {
    let temp = fixture();
    let dir = temp.path();
    compile_asm(
        dir,
        "arm64-apple-macos11",
        "fill",
        ".data\n_padding:.space 16384\n",
    );
    let args = ["--incremental", "--stats", "edit.o", "fill.o"];
    for (triple, value) in [
        ("arm64-apple-macos11", 7),
        ("arm64-apple-macos11", 8),
        ("arm64-apple-ios14", 9),
    ] {
        compile_asm(
            dir,
            triple,
            "edit",
            &format!(".text\n.globl _f\n_f:mov w0,#{value};ret\n.subsections_via_symbols\n"),
        );
        let output = invocation(dir, false, true, "macos", &args)
            .env("BALD_CACHE", dir.join("cache"))
            .output()
            .unwrap();
        if value == 9 {
            failure(output, "a changed iOS object in a macOS patch");
        } else {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            if value == 8 {
                assert!(String::from_utf8_lossy(&output.stderr).contains("patch-link:"));
            }
        }
    }
}

#[test]
fn regular_and_legacy_coalesced_frames_can_be_linked_together() {
    let temp = fixture();
    let dir = temp.path();
    for (name, kind) in [("first", 0), ("second", 0xb)] {
        compile_asm(
            dir,
            "x86_64-apple-macos11",
            name,
            &format!(".text\n.globl _{name}\n_{name}:\n.cfi_startproc\nret\n.cfi_endproc\n"),
        );
        let path = dir.join(format!("{name}.o"));
        let mut bytes = std::fs::read(&path).unwrap();
        let mut found = false;
        for command in load_commands(&bytes) {
            if command.cmd != 0x19 {
                continue;
            }
            for index in 0..le32(&bytes, command.offset + 64) as usize {
                let section = command.offset + 72 + index * 80;
                if bytes[section..section + 16].split(|&b| b == 0).next() == Some(b"__eh_frame") {
                    let flags = (le32(&bytes, section + 64) & !0xff) | kind;
                    bytes[section + 64..section + 68].copy_from_slice(&flags.to_le_bytes());
                    found = true;
                }
            }
        }
        assert!(found);
        std::fs::write(path, bytes).unwrap();
    }
    for reference in [true, false] {
        let output = link(dir, reference, false, &["first.o", "second.o"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn input_sections_cannot_collide_with_generated_got_sections() {
    let temp = fixture();
    let dir = temp.path();
    std::fs::write(dir.join("payload"), [0u8; 8]).unwrap();
    for created in [false, true] {
        let section = if created {
            ""
        } else {
            ".section __DATA_CONST,__got\n.space 8\n"
        };
        compile_asm(
            dir,
            "x86_64-apple-macos11",
            "edit",
            &format!(
                "{section}.data\n_foo:.quad 0\n.text\n.globl _f\n_f:pushq _foo@GOTPCREL(%rip);ret\n"
            ),
        );
        let args = if created {
            vec!["-sectcreate", "__DATA_CONST", "__got", "payload", "edit.o"]
        } else {
            vec!["edit.o"]
        };
        for reference in [true, false] {
            failure(
                link(dir, reference, false, &args),
                "an input section colliding with a synthetic GOT",
            );
        }
    }
}
