//! Resource streams, COFF objects and archives are identified by content.
#![cfg(unix)]

use bald_test_support_base::bald_executable;
use bald_test_support_incremental::{compile_asm, fixture};
use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{bald_as_lld_link, readobj, run};
use std::path::Path;
use std::process::{Command, Output};

#[derive(Clone, Copy, Debug)]
enum Driver {
    Gnu,
    MinGw,
    Msvc,
}

const DRIVERS: [Driver; 3] = [Driver::Gnu, Driver::MinGw, Driver::Msvc];

fn link(dir: &Path, driver: Driver, reference: bool, inputs: &[&str], whole: bool) -> Output {
    let mut command = if reference {
        reference_lld(match driver {
            Driver::Gnu | Driver::MinGw => Flavor::LdLld,
            Driver::Msvc => Flavor::LldLink,
        })
    } else {
        match driver {
            Driver::Gnu => Command::new(bald_executable()),
            Driver::MinGw => {
                let path = dir.join("ld.lld");
                if !path.exists() {
                    std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
                }
                Command::new(path)
            }
            Driver::Msvc => bald_as_lld_link(dir),
        }
    };
    if !reference {
        command.args(["--no-fork", "--threads=1"]);
    }
    match driver {
        Driver::Gnu | Driver::MinGw => {
            command.args(["-m", "i386pep", "-e", "mainCRTStartup", "-o", "out.exe"]);
            if whole {
                command.arg("--whole-archive");
            }
        }
        Driver::Msvc => {
            command.args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/out:out.exe",
            ]);
            if whole {
                command.arg("/wholearchive");
            }
        }
    }
    command
        .current_dir(dir)
        .env("BALD_CACHE", "off")
        .args(inputs)
        .output()
        .unwrap()
}

fn success(output: &Output, driver: Driver, reference: bool, name: &str) {
    assert!(
        output.status.success(),
        "{driver:?}, reference={reference}, input={name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn entry(dir: &Path, calls_helper: bool) {
    let source = if calls_helper {
        ".text\n.globl mainCRTStartup\nmainCRTStartup: jmp resource_helper\n"
    } else {
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n"
    };
    compile_asm(dir, "x86_64-windows-msvc", "entry", source);
}

/// The same COFF layout windres -O coff emits, including an RVA relocation
/// from the resource data entry. A helper forces extraction from an archive.
fn resource_object(dir: &Path) {
    compile_asm(
        dir,
        "x86_64-windows-msvc",
        "resource",
        ".text\n.globl resource_helper\nresource_helper: ret\n\
         .section .rsrc,\"dr\"\n.p2align 2\n\
         .long 0,0,0\n.short 0,1\n.long 10,0x80000018\n\
         .long 0,0,0\n.short 0,1\n.long 1,0x80000030\n\
         .long 0,0,0\n.short 0,1\n.long 1033,72\n\
         .rva payload\n.long 15,0,0\npayload: .ascii \"resource-marker\"\n",
    );
}

fn check_resources(dir: &Path) {
    let dump = readobj(&["--coff-resources"], &dir.join("out.exe"));
    assert!(dump.contains("RCDATA"), "{dump}");
    assert!(dump.contains("resource-marker"), "{dump}");
}

#[test]
fn coff_resource_objects_named_res_follow_the_normal_object_path() {
    let temp = fixture();
    let dir = temp.path();
    entry(dir, true);
    resource_object(dir);
    for name in ["version.rc.res", "RESOURCE.RES"] {
        std::fs::copy(dir.join("resource.o"), dir.join(name)).unwrap();
        for driver in DRIVERS {
            for reference in [true, false] {
                let output = link(dir, driver, reference, &["entry.o", name], false);
                success(&output, driver, reference, name);
                check_resources(dir);
            }
        }
    }
}

#[test]
fn archives_named_res_keep_lazy_extraction_and_whole_archive_modes() {
    let temp = fixture();
    let dir = temp.path();
    resource_object(dir);
    run(Command::new("llvm-ar")
        .current_dir(dir)
        .args(["rcs", "archive.res", "resource.o"]));
    for whole in [false, true] {
        entry(dir, !whole);
        for driver in DRIVERS {
            for reference in [true, false] {
                let output = link(dir, driver, reference, &["entry.o", "archive.res"], whole);
                success(&output, driver, reference, "archive.res");
                check_resources(dir);
            }
        }
    }
}

/// An RCDATA stream's null header, followed by one US-English record.
fn resource_stream() -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0];
    bytes.resize(32, 0);
    bytes.extend_from_slice(&15u32.to_le_bytes());
    bytes.extend_from_slice(&32u32.to_le_bytes());
    for value in [0xffffu16, 10, 0xffff, 1, 0, 0, 0x30, 0x409, 0, 0, 0, 0] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(b"resource-marker");
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

#[test]
fn true_resource_streams_are_converted_independently_of_their_name() {
    let temp = fixture();
    let dir = temp.path();
    entry(dir, false);
    for name in ["resource.res", "resource.obj", "resource.o", "resource"] {
        std::fs::write(dir.join(name), resource_stream()).unwrap();
        for driver in DRIVERS {
            for reference in [true, false] {
                let output = link(dir, driver, reference, &["entry.o", name], false);
                success(&output, driver, reference, name);
                check_resources(dir);
            }
        }
    }
}
