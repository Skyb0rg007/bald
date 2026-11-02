#![cfg(target_os = "linux")]
//! Round-4 audit: real C++ libraries and Rust crates linked through bald's GNU
//! and ld.lld personalities on x86-64, reduced to self-contained reproducers.
//! GNU expectations are GNU ld 2.44's, LLD expectations LLD 23's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Assemble `source` for x86-64 with llvm-mc.
fn mc(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-triple=x86_64-linux-gnu", "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("run llvm-mc");
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Link with bald (personality chosen by `personality_args`); panics on failure.
fn bald(t: &TestDir, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    let o = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .args(args)
        .args(inputs)
        .arg("-o")
        .arg(&image)
        .output()
        .expect("run bald");
    assert!(o.status.success(), "bald {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    image
}

fn sections(image: &Path) -> String {
    let out = Command::new("llvm-readelf").arg("-SW").arg(image).output().expect("run llvm-readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (every Rust proc-macro crate:
/// rustc 1.99 `--crate-type proc-macro` linked through `gcc -B<bald as ld>`;
/// seen with serde_derive/clap_derive/tokio-macros in a cargo build and with a
/// one-function proc macro).
/// rustc links a proc-macro `.so` with `-shared --gc-sections` and a version
/// script exporting `rust_metadata_<crate>`, which is defined in `rmeta.o`'s
/// non-SHF_ALLOC `.rustc` section (that object has no other sections). GNU ld
/// treats every dynamically exported symbol as a GC root, so the section that
/// defines it survives even though it is not allocated. bald's GNU personality
/// discards the whole `.rustc` section (the export degrades to an ABS symbol),
/// so rustc then refuses to load the proc macro ("E0786: no `.rustc` section"),
/// failing every cargo build that uses serde_derive, clap_derive, tokio::main...
/// bald's ld.lld personality keeps the section.
#[test]
fn gnu_gc_sections_keeps_nonalloc_section_defining_exported_symbol() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc or llvm-readelf missing");
        return;
    }
    let t = TestDir::new();
    let rmeta = mc(
        &t,
        "rmeta",
        ".section .rustc,\"\",@progbits\n.globl rust_metadata_pm\n.type rust_metadata_pm,@object\n\
         rust_metadata_pm:\n.ascii \"rust\\0\\0\\0\\x0a\"\n.size rust_metadata_pm, 8\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let code = mc(
        &t,
        "code",
        ".text\n.globl __rustc_proc_macro_decls\n__rustc_proc_macro_decls:\nret\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let list = t.path("list");
    std::fs::write(&list, "{\n  global:\n    __rustc_proc_macro_decls;\n    rust_metadata_pm;\n  local:\n    *;\n};\n")
        .unwrap();
    let vs = format!("--version-script={}", list.display());
    let so = bald(&t, "libpm.so", &["-m", "elf_x86_64", "-shared", "--gc-sections", &vs], &[&code, &rmeta]);
    assert!(
        sections(&so).contains(" .rustc "),
        "GNU ld keeps the non-alloc .rustc section that defines the exported rust_metadata symbol; bald dropped it:\n{}",
        sections(&so)
    );
}
