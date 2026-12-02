#![cfg(target_os = "linux")]

use crate::support::mc;
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::available;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bald(t: &TestDir, out: &str, args: &[&str], inputs: &[&Path]) -> PathBuf {
    let image = t.path(out);
    let o = Command::new(bald_bfd_executable())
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

#[test]
fn gnu_gc_sections_keeps_nonalloc_section_defining_exported_symbol() {
    if !available("llvm-mc") || !available("llvm-readelf") {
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
