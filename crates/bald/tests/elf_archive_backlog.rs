#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr_opt};
use std::process::Command;

#[test]
fn only_data_archive_definitions_upgrade_a_common_symbol() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "common.s",
        ".text\n.globl _start\n_start: ret\n.comm common,8,8\n",
        &[],
    );
    for kind in ["function", "gnu_indirect_function", "object"] {
        let source = format!(
            "{}\n.globl common\n.type common,@{kind}\ncommon: {}\n.globl extracted_marker\n.set extracted_marker,23\n",
            if kind == "object" { ".data" } else { ".text" },
            if kind == "object" { ".quad 7" } else { "ret" }
        );
        let object = t.obj("provider.s", &source, &[]);
        let archive = t.path("libprovider.a");
        output_ok(
            Command::new("ar").arg("rcs").arg(&archive).arg(&object),
            "ar",
        );
        let image = t.path("image");
        let result = Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .arg("--no-fork")
            .arg(&main)
            .arg(&archive)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{kind}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            sym_addr_opt(&image, "extracted_marker").is_some(),
            kind == "object",
            "{kind}: {}",
            readelf_stdout(&["-sW"], &image)
        );
    }
}
