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

#[test]
fn lld_forced_roots_are_read_before_libraries_and_late_entry_roots() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let provider = t.obj(
        "forced.s",
        ".text\n.globl forced\nforced: ret\n.globl marker\n.set marker,23\n",
        &[],
    );
    let archive = t.path("libforced.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&provider),
        "ar",
    );
    let shared = t.path("libforced.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&shared),
        "ld",
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for explicit in [false, true] {
        let image = t.path("forced.out");
        let mut cmd = Command::new(&lld);
        cmd.env("BALD_CACHE", "off")
            .args(["--no-fork", "-e", "forced"]);
        if explicit {
            cmd.args(["-u", "forced"]);
        }
        output_ok(
            cmd.arg(&archive).arg(&shared).arg("-o").arg(&image),
            "forced link",
        );
        // A late entry root uses the DSO; -u extracts the archive first.
        assert_eq!(sym_addr_opt(&image, "marker").is_some(), explicit);
    }
}

#[test]
fn lld_fortran_common_only_consults_archives_read_after_the_common() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "common-order.s",
        ".text\n.globl _start\n_start: ret\n.comm common,8,8\n",
        &[],
    );
    let provider = t.obj("data-order.s", ".data\n.globl common\n.type common,@object\ncommon: .quad 7\n.globl marker\n.set marker,23\n", &[]);
    let archive = t.path("liborder.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&provider),
        "ar",
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for grouped in [false, true] {
        for early in [false, true] {
            let image = t.path("common-order.out");
            let mut cmd = Command::new(&lld);
            cmd.env("BALD_CACHE", "off")
                .args(["--no-fork", "--fortran-common"]);
            if grouped {
                cmd.arg("--start-group");
            }
            if early {
                cmd.arg(&archive).arg(&main);
            } else {
                cmd.arg(&main).arg(&archive);
            }
            if grouped {
                cmd.arg("--end-group");
            }
            output_ok(cmd.arg("-o").arg(&image), "COMMON link");
            assert_eq!(
                sym_addr_opt(&image, "marker").is_some(),
                !early,
                "grouped={grouped} early={early}"
            );
        }
    }
}

#[test]
fn an_unneeded_dso_does_not_shadow_an_archive_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("need.s", ".text\n.globl _start\n_start: call value\n", &[]);
    let provider = t.obj(
        "value.s",
        ".text\n.globl value\nvalue: ret\n.globl marker\n.set marker,23\n",
        &[],
    );
    let archive = t.path("libvalue.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&provider),
        "ar",
    );
    let shared = t.path("libvalue.so");
    output_ok(
        Command::new("ld")
            .arg("-shared")
            .arg(&provider)
            .arg("-o")
            .arg(&shared),
        "ld",
    );
    for forced in [false, true] {
        let image = t.path("needed.out");
        let mut cmd = Command::new(bald_executable());
        cmd.env("BALD_CACHE", "off")
            .args(["--no-fork", "--as-needed"]);
        if forced {
            cmd.args(["-u", "value"]);
        }
        cmd.arg(&shared).arg(&archive);
        if !forced {
            cmd.arg(&main);
        }
        output_ok(cmd.arg("-o").arg(&image), "as-needed link");
        assert!(sym_addr_opt(&image, "marker").is_some());
    }
}
