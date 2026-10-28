//! Large byte-only edits retain incremental state for later structural edits.
#![cfg(unix)]
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::process::Command;

#[test]
fn plain_edits_then_general_placement_keep_state_and_coordinates_current() {
    if !have_tools() {
        return;
    }
    for archive in [false, true] {
        let t = Md::new();
        std::fs::create_dir(t.path("fresh")).unwrap();
        let anchor = |extra: bool| {
            t.cc_for(
                "arm64-apple-macos11",
                "anchor.s",
                &format!(
                    ".text\n.globl _anchor\n_anchor: ret\n{}\n.subsections_via_symbols\n",
                    if extra {
                        ".globl _added\n_added: ret"
                    } else {
                        ""
                    }
                ),
            )
        };
        let fixed = anchor(false);
        let stage = |value: u8, sparse: bool| {
            let size = (17 << 20) + 37;
            let bytes = if sparse {
                format!(".byte {value}\n.fill {},1,2\n", size - 1)
            } else {
                format!(".fill {size},1,{value}\n")
            };
            let object = t.cc_for("arm64-apple-macos11", "payload.s", &format!(
                ".data\n.globl _payload\n_payload: .quad _anchor\n{bytes}.subsections_via_symbols\n"));
            if archive {
                let _ = std::fs::remove_file(t.path("inputs.a"));
                t.archive("inputs.a", &[&object])
            } else {
                object
            }
        };
        let link = |cold: bool, input: &std::path::Path| {
            let mut cmd = bald_test_support_macho::macho::link_command();
            cmd.args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--incremental",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/plain",
            ])
            .arg(&fixed);
            if archive {
                cmd.arg("-force_load");
            }
            let result = cmd
                .arg(input)
                .arg("-o")
                .arg(t.path(if cold { "fresh/out" } else { "out" }))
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
            assert_success(&result, "incremental plain link");
            String::from_utf8_lossy(&result.stderr).into_owned()
        };
        let input = stage(1, false);
        link(false, &input);
        for (value, sparse) in [(2, false), (3, true), (4, true)] {
            if value == 4 {
                // rustc removes the output; the retained copy follows the last patch.
                std::fs::remove_file(t.path("out")).unwrap();
            }
            let input = stage(value, sparse);
            let log = link(false, &input);
            assert!(log.contains("patch-plain:"), "{log}");
            assert!(link(false, &input).contains("null-link:"));
            let patched = std::fs::read(t.path("out")).unwrap();
            link(true, &input);
            assert!(
                patched == std::fs::read(t.path("fresh/out")).unwrap(),
                "plain output differs from cold"
            );
        }
        // A structural edit to a different object still reads the refreshed state.
        anchor(true);
        let log = link(false, &input);
        assert!(
            log.contains("patch-link:") && !log.contains("patch-plain:"),
            "{log}"
        );
        let bytes = std::fs::read(t.path("out")).unwrap();
        assert!(
            symbol_table(&bytes)
                .iter()
                .any(|symbol| symbol.name == "_added")
        );
        let input = stage(5, true);
        let log = link(false, &input);
        assert!(!log.contains("patch-plain:"), "{log}");
        link(true, &input);
        let payload = |name| {
            let bytes = std::fs::read(t.path(name)).unwrap();
            let symbols = symbol_table(&bytes);
            let addr = symbols
                .iter()
                .find(|symbol| symbol.name == "_payload")
                .unwrap()
                .n_value;
            read_at_vmaddr(&bytes, addr + 8, 17 << 20).unwrap().to_vec()
        };
        assert!(
            payload("out") == payload("fresh/out"),
            "payload differs from cold"
        );
        // Corrupt state cannot be refreshed by the plain route.
        let mut state = std::fs::read(t.path("cache.macho-incremental")).unwrap();
        state[24] ^= 1;
        std::fs::write(t.path("cache.macho-incremental"), state).unwrap();
        let input = stage(6, true);
        let log = link(false, &input);
        assert!(!log.contains("patch-plain:"), "{log}");
        assert!(log.contains("incremental state is unreadable"), "{log}");
    }
}

#[test]
fn oversized_structural_growth_declines_before_patch_loading_but_small_growth_patches() {
    if !have_tools() {
        return;
    }
    for size in [64 << 10, 17 << 20] {
        let t = Md::new();
        std::fs::create_dir(t.path("fresh")).unwrap();
        let anchor = t.cc_for(
            "arm64-apple-macos11",
            "anchor.s",
            ".text\n.globl _anchor\n_anchor: ret\n.subsections_via_symbols\n",
        );
        let stage = |extra: usize, value: u8| {
            t.cc_for(
                "arm64-apple-macos11",
                "grow.s",
                &format!(
                    ".data\n.globl _payload\n_payload: .quad _anchor\n.fill {},1,{value}\n.subsections_via_symbols\n",
                    size + extra
                ),
            )
        };
        let link = |cold: bool, input: &std::path::Path| {
            let result = Command::new(env!("CARGO_BIN_EXE_bald"))
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--incremental",
                    "-dylib",
                    "-arch",
                    "arm64",
                    "-platform_version",
                    "macos",
                    "11",
                    "11",
                    "-install_name",
                    "/grow",
                ])
                .arg(&anchor)
                .arg(input)
                .arg("-o")
                .arg(t.path(if cold { "fresh/out" } else { "out" }))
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
            assert_success(&result, "incremental growth link");
            String::from_utf8_lossy(&result.stderr).into_owned()
        };
        let input = stage(0, 1);
        link(false, &input);
        let input = stage(16, 2);
        let log = link(false, &input);
        if size > 16 << 20 {
            assert!(
                log.contains("changed inputs are not safely patchable"),
                "{log}"
            );
            assert!(
                !log.contains("patch-load:") && !log.contains("patch-link:"),
                "{log}"
            );
        } else {
            assert!(log.contains("patch-link:"), "{log}");
        }
        let compare = |expected: &[u8], actual: &[u8]| {
            if size > 16 << 20 {
                assert!(expected == actual);
            } else {
                // General placement retains existing reserves and addresses.
                let payload = |bytes: &[u8]| {
                    let addr = symbol_table(bytes)
                        .iter()
                        .find(|symbol| symbol.name == "_payload")
                        .unwrap()
                        .n_value;
                    read_at_vmaddr(bytes, addr, size + 16).unwrap()
                };
                assert_eq!(payload(expected), payload(actual));
            }
        };
        let grown = std::fs::read(t.path("out")).unwrap();
        link(true, &input);
        compare(&grown, &std::fs::read(t.path("fresh/out")).unwrap());
        assert!(link(false, &input).contains("null-link:"));
        // The new full-link generation must remain eligible for plain edits.
        let input = stage(16, 3);
        let log = link(false, &input);
        assert!(log.contains("patch-link:"), "{log}");
        if size > 16 << 20 {
            assert!(log.contains("patch-plain:"), "{log}");
        }
        let patched = std::fs::read(t.path("out")).unwrap();
        link(true, &input);
        compare(&patched, &std::fs::read(t.path("fresh/out")).unwrap());
        if size > 16 << 20 {
            // The plain proof includes the complete input length, including
            // trailing padding; this still takes the early policy refusal.
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&input)
                .unwrap()
                .write_all(&[0; 16])
                .unwrap();
            let log = link(false, &input);
            assert!(
                log.contains("changed inputs are not safely patchable"),
                "{log}"
            );
            assert!(!log.contains("patch-load:"), "{log}");
        }
    }
}
