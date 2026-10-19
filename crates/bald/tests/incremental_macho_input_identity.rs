//! Positional null renames must preserve which identical archive was selected.
#![cfg(unix)]
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, llvm_tool};
use std::process::Command;

#[test]
fn identical_archive_reordering_preserves_selected_input_identity() {
    if !have_tools() {
        eprintln!("skipping: LLVM Mach-O tools unavailable");
        return;
    }
    for incremental in [false, true] {
        exercise(false, incremental);
    }
    exercise(true, false);
}

fn exercise(policy_change: bool, incremental: bool) {
    let t = Md::new();
    t.cc_for(
        "arm64-apple-macos11",
        "entry.s",
        ".text\n.globl _entry\n_entry: mov w1,#0\nb _value\n.subsections_via_symbols\n",
    );
    let archive = |name: &str, value| {
        t.cc_for(
            "arm64-apple-macos11",
            "value.s",
            &format!(
                ".text\n.globl _value\n_value: mov w0,#{value}\nret\n.subsections_via_symbols\n"
            ),
        );
        let output = llvm_tool("llvm-ar")
            .arg("rcs")
            .arg(t.path(name))
            .arg(t.path("value.o"))
            .output()
            .unwrap();
        assert_success(&output, "archive");
    };
    let link = |reversed: bool, fresh: bool| {
        let mut command = Command::new(bald_executable());
        command
            .args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/identity",
                "-S",
                "-no_fixup_chains",
                "-o",
            ])
            .arg(t.path("out"));
        if incremental {
            command.arg("--incremental");
        }
        command.arg(if reversed && policy_change {
            "--icf=all"
        } else {
            "-no_deduplicate"
        });
        let archives = if reversed {
            ["Y.a", "X.a"]
        } else {
            ["X.a", "Y.a"]
        };
        let output = command
            .arg(t.path("entry.o"))
            .args(archives.map(|name| t.path(name)))
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    t.path("cache").into_os_string()
                },
            )
            .output()
            .unwrap();
        assert_success(&output, "input identity link");
        String::from_utf8(output.stderr).unwrap()
    };
    let verify = |value: u32, log: &str| {
        let image = std::fs::read(t.path("out")).unwrap();
        let symbol = symbol_table(&image)
            .into_iter()
            .find(|s| s.name == "_value")
            .unwrap();
        assert_eq!(
            read_at_vmaddr(&image, symbol.n_value, 4).unwrap(),
            (0x5280_0000 | value << 5).to_le_bytes(),
            "{log}"
        );
    };
    archive("X.a", 42);
    archive("Y.a", 42);
    link(false, false);
    let original = std::fs::read(t.path("out")).unwrap();
    let log = link(true, false);
    assert_eq!(original, std::fs::read(t.path("out")).unwrap(), "{log}");
    if !policy_change {
        assert!(log.contains("null-link:"), "{log}");
        // Updating an unrelated object must also carry the unchanged selected
        // archive member's source name into the next incremental state.
        t.cc_for(
            "arm64-apple-macos11",
            "entry.s",
            ".text\n.globl _entry\n_entry: mov w1,#1\nb _value\n.subsections_via_symbols\n",
        );
        let log = link(true, false);
        assert!(log.contains("patch-link:"), "{log}");
        verify(42, &log);
    }
    for value in [43, 44, 42] {
        archive("Y.a", value);
        let log = link(true, false);
        verify(value, &log);
        if !policy_change {
            assert!(log.contains("patch-link:"), "{log}");
        }
        assert!(link(true, false).contains("null-link:"));
    }
    archive("X.a", 99);
    let log = link(true, false);
    verify(42, &log);
    let cached = std::fs::read(t.path("out")).unwrap();
    link(true, true);
    verify(42, "fresh link");
    if !incremental {
        assert!(
            cached == std::fs::read(t.path("out")).unwrap(),
            "same-size patch differs from a fresh link: {log}"
        );
    }
}
