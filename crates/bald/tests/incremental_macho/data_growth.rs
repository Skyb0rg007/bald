//! Large plain data patches keep live bytes, clear freed tails, and retain state.
#![cfg(unix)]
use bald_test_support_macho::image::{read_at_vmaddr, symbol_table};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

#[test]
fn plain_data_growth_and_shrink_preserve_addresses_and_clear_old_tails() {
    if !have_tools() {
        return;
    }
    for archive in [false, true] {
        for size in [4 << 20, 17 << 20] {
            let t = Md::new();
            std::fs::create_dir(t.path("fresh")).unwrap();
            let stage = |length, value| {
                let object = t.cc_for(
                    "arm64-apple-macos11",
                    "data.s",
                    &format!(".data\n.globl _payload\n_payload: .fill {length},1,{value}\n.subsections_via_symbols\n"),
                );
                if archive {
                    let _ = std::fs::remove_file(t.path("data.a"));
                    t.archive("data.a", &[&object])
                } else {
                    object
                }
            };
            let link = |input: &std::path::Path, cold: bool| {
                let mut command = bald_test_support_macho::macho::link_command();
                if archive {
                    command.arg("-all_load");
                }
                let result = command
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
                        "/data-growth",
                    ])
                    .arg(input)
                    .arg("-o")
                    .arg(t.path(if cold { "fresh/out" } else { "out" }))
                    .env("BALD_CACHE", if cold { "0".into() } else { t.path("cache").into_os_string() })
                    .output()
                    .unwrap();
                assert_success(&result, "data growth link");
                String::from_utf8_lossy(&result.stderr).into_owned()
            };
            let address = |bytes: &[u8]| symbol_table(bytes).iter().find(|s| s.name == "_payload").unwrap().n_value;
            let input = stage(size, 1);
            link(&input, false);
            let original = std::fs::read(t.path("out")).unwrap();
            let original_address = address(&original);
            let mut previous = size;
            for (length, value) in [(size + 16, 2), (size / 2, 3), (size / 2 + 32, 4)] {
                let input = stage(length, value);
                let log = link(&input, false);
                if !cfg!(target_os = "macos") && length > 16 << 20 {
                    // The measured large-data patch exception is Darwin-only.
                    // Other hosts must fall back to the same bytes as a cold link.
                    assert!(!log.contains("patch-link:"), "{log}");
                    link(&input, true);
                    assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(t.path("fresh/out")).unwrap());
                    continue;
                }
                assert!(log.contains("patch-link:"), "{log}");
                let patched = std::fs::read(t.path("out")).unwrap();
                assert_eq!(address(&patched), original_address);
                assert_eq!(read_at_vmaddr(&patched, original_address, length).unwrap(), vec![value; length]);
                if length < previous {
                    assert_eq!(
                        read_at_vmaddr(&patched, original_address + length as u64, previous - length).unwrap(),
                        vec![0; previous - length]
                    );
                }
                link(&input, true);
                let cold = std::fs::read(t.path("fresh/out")).unwrap();
                assert_eq!(
                    read_at_vmaddr(&patched, original_address, length),
                    read_at_vmaddr(&cold, address(&cold), length)
                );
                assert!(link(&input, false).contains("null-link:"));
                // Restoring an executed/deleted output must use the last patch's
                // UUID and state, including its cleared data tail.
                std::fs::remove_file(t.path("out")).unwrap();
                assert!(link(&input, false).contains("null-link:"));
                assert!(patched == std::fs::read(t.path("out")).unwrap());
                previous = length;
            }
        }
    }
}
