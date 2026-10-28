//! Full fallbacks may reuse only unchanged pages from the recorded predecessor.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::os::unix::fs::FileExt as _;
use std::process::Command;

#[test]
fn resized_full_links_reuse_pages_and_reject_a_mutated_predecessor() {
    if !have_tools() {
        return;
    }
    for (size, archive) in [
        (64 << 10, false),
        (64 << 10, true),
        (3 << 20, false),
        (3 << 20, true),
    ] {
        let t = Md::new();
        let two = t.cc_for(
            "arm64-apple-macos11",
            "two.s",
            &format!(".data\n.globl _two\n_two: .fill {size},1,91\n.subsections_via_symbols\n"),
        );
        let stage = |growth: usize| {
            let one = t.cc_for(
                "arm64-apple-macos11",
                "one.s",
                &format!(
                    ".data\n.globl _one\n_one: .fill {},1,37\n.subsections_via_symbols\n",
                    size + growth
                ),
            );
            if archive {
                let _ = std::fs::remove_file(t.path("inputs.a"));
                t.archive("inputs.a", &[&one, &two]);
            }
        };
        let link = |cold: bool| {
            let mut command = bald_test_support_macho::macho::link_command();
            command.args([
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
                "/signature-reuse",
            ]);
            if archive {
                command.arg("-force_load").arg(t.path("inputs.a"));
            } else {
                command.arg(t.path("one.o")).arg(&two);
            }
            let result = command
                .arg("-o")
                .arg(t.path("out"))
                .env(
                    "BALD_CACHE",
                    if cold {
                        "0".into()
                    } else {
                        t.path("cache").into_os_string()
                    },
                )
                .output()
                .unwrap();
            assert_success(&result, "Mach-O signature reuse");
            String::from_utf8_lossy(&result.stderr).into_owned()
        };
        stage(0);
        link(false);
        stage(16);
        let log = link(false);
        assert!(log.contains("macho-sign-reuse"), "{log}");
        assert!(
            !log.contains("patch-link:"),
            "this test must exercise a full fallback: {log}"
        );
        let rebuilt = std::fs::read(t.path("out")).unwrap();
        assert!(link(false).contains("null-link:"));
        link(true);
        assert_eq!(rebuilt, std::fs::read(t.path("out")).unwrap());
        // Reestablish a recorded generation after the cache-disabled rewrite.
        link(false);
        let file = std::fs::File::options()
            .write(true)
            .open(t.path("out"))
            .unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        file.write_all_at(&[99], 4096).unwrap();
        file.set_modified(modified).unwrap();
        stage(32);
        let log = link(false);
        assert!(
            !log.contains("macho-sign-reuse"),
            "a changed predecessor cannot supply hashes: {log}"
        );
        let rebuilt = std::fs::read(t.path("out")).unwrap();
        link(true);
        assert_eq!(rebuilt, std::fs::read(t.path("out")).unwrap());
    }
}
