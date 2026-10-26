//! Mixed and Rust-only indexes must preserve DWARF lookup and string edits.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_elf64_view::Elf64View;
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use std::path::Path;
use std::process::Command;

fn debugger(image: &Path, renamed: bool, mixed: bool) {
    let gdb = std::env::var_os("BALD_TEST_GDB").unwrap_or_else(|| "gdb".into());
    if !Command::new(&gdb)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let mut command = Command::new(gdb);
    command
        .args([
            "-nx",
            "-batch",
            "-iex",
            "set debuginfod enabled off",
            "-iex",
            "set index-cache enabled off",
            "-iex",
            "set auto-load off",
        ])
        .arg(image);
    if mixed {
        command.args(["-ex", "set language c", "-ex", "ptype struct Indexed"]);
    }
    command.args([
        "-ex",
        "set language rust",
        "-ex",
        if renamed {
            "ptype rust_fixture::rust_probe::Gadget"
        } else {
            "ptype rust_fixture::rust_probe::Widget"
        },
        "-ex",
        "info address rust_fixture::rust_probe::compute",
        "-ex",
        "info address rust_fixture::rust_probe::OFFSET",
    ]);
    let output = output_ok(&mut command, "read complete mixed Rust index in GDB");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("value: u64"), "{text}");
    assert!(
        text.contains("rust_probe::compute") && text.contains("rust_probe::OFFSET"),
        "{text}"
    );
    assert!(!text.contains("No symbol"), "{text}");
    if mixed {
        assert!(text.contains("long value;"), "{text}");
    }
}

fn link(
    t: &TestDir,
    object: &Path,
    c: Option<&Path>,
    cache: &Path,
    compressed: bool,
) -> std::path::PathBuf {
    let image = t.path("rust.so");
    let mut command = Command::new(bald_executable());
    command
        .env("BALD_CACHE", cache)
        .args([
            "--no-fork",
            "-shared",
            "--gdb-index",
            "--fatal-warnings",
            "--incremental",
            "--build-id=uuid",
            "--threads=4",
        ])
        .arg(object);
    if let Some(c) = c {
        command.arg(c);
    }
    if compressed {
        command.arg("--compress-debug-sections=zlib");
    }
    output_ok(
        command.arg("-o").arg(&image),
        "link Rust DWARF with a complete name index",
    );
    assert!(readelf_stdout(&["-SW"], &image).contains(" .gdb_index "));
    image
}

fn section(data: &[u8], name: &str) -> std::ops::Range<usize> {
    let elf = Elf64View::parse(data).unwrap();
    elf.sections()
        .find(|header| elf.section_name(*header) == Some(name.as_bytes()))
        .unwrap()
        .file_range(data.len())
        .unwrap()
}

fn dump(object: &Path, name: &str) -> Vec<u8> {
    let data = std::fs::read(object).unwrap();
    data[section(&data, name)].to_vec()
}

#[test]
fn rust_names_cover_types_functions_statics_and_debug_string_only_edits() {
    if !available("clang") || !available("rustc") {
        return;
    }
    let mut t = TestDir::new();
    let c = t.compile(
        "indexed.c",
        "struct Indexed { long value; }; struct Indexed indexed = {42};",
        &["-g", "-gdwarf-4", "-ggnu-pubnames", "-fPIC"],
    );
    let source = t.path("rust.rs");
    std::fs::write(
        &source,
        r#"#![no_std]
pub mod rust_probe {
    pub struct Widget { pub value: u64 }
    #[used] pub static OFFSET: u64 = 17;
    #[inline(never)] pub fn compute(widget: &Widget) -> u64 {
        widget.value.wrapping_add(unsafe { core::ptr::read_volatile(&OFFSET) })
    }
}
#[unsafe(no_mangle)] pub extern "C" fn rust_entry(value: u64) -> u64 {
    rust_probe::compute(&rust_probe::Widget { value })
}
"#,
    )
    .unwrap();
    for version in [4, 5] {
        for compressed in [false, true] {
            for mixed in [false, true] {
                let object = t.path("rust.o");
                output_ok(
                    Command::new("rustc")
                        .args([
                            "--crate-type=lib",
                            "--crate-name=rust_fixture",
                            "--edition=2024",
                            "--emit=obj",
                            "-Cdebuginfo=2",
                            "-Copt-level=2",
                            "-Cpanic=abort",
                        ])
                        .arg(format!("-Cdwarf-version={version}"))
                        .arg(&source)
                        .arg("-o")
                        .arg(&object),
                    "compile Rust DWARF fixture",
                );
                let cache = t.path(&format!("rust-{version}-{compressed}-{mixed}.cache"));
                let c = mixed.then_some(c.as_path());
                for cached in [false, true, true] {
                    let image = link(
                        &t,
                        &object,
                        c,
                        if cached { &cache } else { Path::new("0") },
                        compressed,
                    );
                    let index = readelf_stdout(&["--debug-dump=gdb_index"], &image);
                    assert!(
                        index.contains("rust_fixture::rust_probe::Widget"),
                        "{index}"
                    );
                    debugger(&image, false, mixed);
                }
                let before_info = dump(&object, ".debug_info");
                let before_abbrev = dump(&object, ".debug_abbrev");
                let mut bytes = dump(&object, ".debug_str");
                let mut changed = 0;
                for start in 0..bytes.len().saturating_sub(5) {
                    if &bytes[start..start + 6] == b"Widget" {
                        bytes[start..start + 6].copy_from_slice(b"Gadget");
                        changed += 1;
                    }
                }
                assert!(changed > 0);
                let mut data = std::fs::read(&object).unwrap();
                let range = section(&data, ".debug_str");
                data[range].copy_from_slice(&bytes);
                std::fs::write(&object, data).unwrap();
                assert_eq!(before_info, dump(&object, ".debug_info"));
                assert_eq!(before_abbrev, dump(&object, ".debug_abbrev"));
                let image = link(&t, &object, c, &cache, compressed);
                let index = readelf_stdout(&["--debug-dump=gdb_index"], &image);
                assert!(
                    index.contains("rust_fixture::rust_probe::Gadget"),
                    "{index}"
                );
                assert!(!index.contains("Widget"), "{index}");
                debugger(&image, true, mixed);
                if version == 5 && compressed && mixed {
                    let debug = t.path("rust.debug");
                    let program = t.path("split.so");
                    output_ok(
                        Command::new(bald_executable())
                            .env("BALD_CACHE", "0")
                            .args([
                                "--no-fork",
                                "-shared",
                                "--gdb-index",
                                "--fatal-warnings",
                                "--compress-debug-sections=zlib",
                            ])
                            .arg(format!("--separate-debug-file={}", debug.display()))
                            .arg(&object)
                            .arg(c.unwrap())
                            .arg("-o")
                            .arg(&program),
                        "build a complete Rust index in a separate debug file",
                    );
                    assert!(readelf_stdout(&["--debug-dump=gdb_index"], &debug).contains("Gadget"));
                    debugger(&program, true, mixed);
                }
            }
        }
    }
}
