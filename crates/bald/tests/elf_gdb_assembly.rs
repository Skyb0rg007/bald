//! Label-only assembler CUs need address coverage, but no GDB name entries.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, clang_object, readelf_stdout};
use std::path::Path;
use std::process::Command;

fn debugger(image: &Path) {
    let gdb = std::env::var_os("BALD_TEST_GDB").unwrap_or_else(|| "gdb".into());
    if !Command::new(&gdb)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return;
    }
    let out = output_ok(
        Command::new(gdb)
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
            .arg(image)
            .args(["-ex", "ptype struct Indexed", "-ex", "info line asm_probe"]),
        "read mixed C/assembly index in GDB",
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("long value;"), "{text}");
    assert!(
        text.contains("assembly.S") && text.contains("asm_probe"),
        "{text}"
    );
    assert!(!text.contains("No line number"), "{text}");
}

#[test]
fn label_only_assembly_preserves_a_complete_mixed_gdb_index() {
    if !available("clang") {
        return;
    }
    let mut t = TestDir::new();
    let c = t.compile(
        "indexed.c",
        "struct Indexed { long value; }; struct Indexed indexed = {42};",
        &["-g", "-gdwarf-4", "-ggnu-pubnames", "-fPIC"],
    );
    for version in [4, 5] {
        let assembly = clang_object(
            &t.path("assembly.S"),
            ".text\n.globl asm_probe\n.type asm_probe,@function\nasm_probe:\n\
             mov $42,%eax\nret\n.size asm_probe,.-asm_probe\n\
             .section .note.GNU-stack,\"\",@progbits\n",
            &["-g", &format!("-gdwarf-{version}")],
        );
        for reverse in [false, true] {
            for compressed in [false, true] {
                let inputs = if reverse {
                    [&assembly, &c]
                } else {
                    [&c, &assembly]
                };
                let cache = t.path(&format!("gdb-{version}-{reverse}-{compressed}.cache"));
                for (attempt, cached) in [false, true, true].into_iter().enumerate() {
                    let image = t.path("mixed.so");
                    let mut command = Command::new(bald_executable());
                    command
                        .env(
                            "BALD_CACHE",
                            if cached {
                                cache.as_path()
                            } else {
                                Path::new("0")
                            },
                        )
                        .args([
                            "--no-fork",
                            "-shared",
                            "--gdb-index",
                            "--fatal-warnings",
                            "--incremental",
                            "--build-id=uuid",
                            "--threads=4",
                        ])
                        .args(inputs)
                        .arg("-o")
                        .arg(&image);
                    if compressed {
                        command.arg("--compress-debug-sections=zlib");
                    }
                    output_ok(
                        &mut command,
                        "link mixed C/assembly index without incomplete-index warnings",
                    );
                    assert!(readelf_stdout(&["-SW"], &image).contains(" .gdb_index "));
                    let index = readelf_stdout(&["--debug-dump=gdb_index"], &image);
                    assert!(index.contains("Indexed"), "{index}");
                    if attempt == 2 {
                        debugger(&image);
                    }
                }
            }
        }
    }
}
