//! Dense and sparse signed patches must match a full link across generations.
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::process::Command;

#[test]
fn large_loose_and_archived_patches_preserve_relocations_and_signatures() {
    if !have_tools() {
        return;
    }
    for archive in [false, true] {
        let t = Md::new();
        let anchor = t.cc_for(
            "arm64-apple-macos11",
            "anchor.s",
            ".text\n.globl _anchor\n_anchor: ret\n.subsections_via_symbols\n",
        );
        let size = (17 << 20) + 37;
        let stage = |value: u8, sparse: bool, grow: bool| {
            let bytes = if sparse {
                format!(
                    ".fill {},1,2\n.byte 3\n.fill {},1,2\n",
                    3 << 20,
                    size - (3 << 20) - 1
                )
            } else {
                format!(".fill {},1,{value}\n", size + usize::from(grow) * 16)
            };
            let object = t.cc_for(
                "arm64-apple-macos11",
                "payload.s",
                &format!(".data\n.globl _payload\n_payload:\n.quad _anchor\n{bytes}.subsections_via_symbols\n"),
            );
            if archive {
                let _ = std::fs::remove_file(t.path("inputs.a"));
                t.archive("inputs.a", &[&object])
            } else {
                object
            }
        };
        let link = |cold: bool, input: &std::path::Path| {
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
                "/large-patch",
            ]);
            command.arg(&anchor);
            if archive {
                command.arg("-force_load");
            }
            let result = command
                .arg(input)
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
            assert_success(&result, "Mach-O link");
            String::from_utf8_lossy(&result.stderr).into_owned()
        };
        let input = stage(1, false, false);
        link(false, &input);
        let input = stage(2, false, false);
        let log = link(false, &input);
        assert!(log.contains("patch-link:"), "{log}");
        assert!(link(false, &input).contains("null-link:"));
        let input = stage(2, true, false);
        let log = link(false, &input);
        assert!(log.contains("patch-link:"), "{log}");
        let patched = std::fs::read(t.path("out")).unwrap();
        link(true, &input);
        assert_eq!(patched, std::fs::read(t.path("out")).unwrap());
        link(false, &input);
        // After an ordinary archive patch the member digest is unknown.
        // A same-size edit under a relocation must still be refused.
        let object = t.cc_for("arm64-apple-macos11", "payload.s", &format!(
            ".data\n.globl _payload\n_payload:\n.quad _anchor+8\n.fill {size},1,4\n.subsections_via_symbols\n"));
        let input = if archive {
            std::fs::remove_file(t.path("inputs.a")).unwrap();
            t.archive("inputs.a", &[&object])
        } else {
            object
        };
        let log = link(false, &input);
        assert!(!log.contains("patch-link:"), "{log}");
        let replanned = std::fs::read(t.path("out")).unwrap();
        link(true, &input);
        assert!(replanned == std::fs::read(t.path("out")).unwrap());
        link(false, &input);
        let input = stage(4, false, true);
        let log = link(false, &input);
        assert!(!log.contains("patch-link:"), "{log}");
        if archive {
            assert!(
                log.contains("changed inputs are not safely patchable"),
                "{log}"
            );
        }
        let replanned = std::fs::read(t.path("out")).unwrap();
        link(true, &input);
        assert_eq!(replanned, std::fs::read(t.path("out")).unwrap());
    }
}

#[test]
fn ordinary_patches_keep_archives_with_resized_unselected_members() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let entry = t.cc_for(
        "arm64-apple-macos11",
        "entry.s",
        ".text\n.globl _entry\n_entry: b _value\n.subsections_via_symbols\n",
    );
    let value = t.cc_for(
        "arm64-apple-macos11",
        "value.s",
        ".text\n.globl _value\n_value: mov w0,#42\nret\n.subsections_via_symbols\n",
    );
    let stage = |size: usize| {
        let unused = t.cc_for(
            "arm64-apple-macos11",
            "unused.s",
            &format!(
                ".data\n.globl _unused\n_unused: .fill {size},1,7\n.subsections_via_symbols\n"
            ),
        );
        let _ = std::fs::remove_file(t.path("libparts.a"));
        t.archive("libparts.a", &[&value, &unused])
    };
    let link = |archive: &std::path::Path, cold: bool| {
        let result = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args([
                "--no-fork",
                "--stats",
                "-dylib",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/unselected",
            ])
            .arg(&entry)
            .arg(archive)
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
        assert_success(&result, "link archive with unselected member");
        String::from_utf8_lossy(&result.stderr).into_owned()
    };
    link(&stage(2 << 20), false);
    let archive = stage(3 << 20);
    let log = link(&archive, false);
    assert!(log.contains("patch-link:"), "{log}");
    let patched = std::fs::read(t.path("out")).unwrap();
    link(&archive, true);
    assert_eq!(patched, std::fs::read(t.path("out")).unwrap());
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn native_copy_hashes_are_persisted_and_null_relinks_keep_their_proof() {
    use bald_input_cache_format::CacheHeader;
    use bald_input_cache_notes::DecodedCacheNotes;
    use bald_input_fingerprint::probe_hash;
    use std::os::unix::fs::FileExt as _;
    if !have_tools() {
        return;
    }
    for archive in [false, true] {
        let t = Md::new();
        for size in [17 << 20, (17 << 20) + 16] {
            let object = t.cc_for("arm64-apple-macos11", "copied.s", &format!(
                ".data\n.globl _payload\n_payload:\n.fill {size},1,7\n.subsections_via_symbols\n"
            ));
            let input = if archive {
                let _ = std::fs::remove_file(t.path("copied.a"));
                t.archive("copied.a", &[&object])
            } else {
                object
            };
            let original = std::fs::read(&input).unwrap();
            let link = |cache: &std::ffi::OsStr| {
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
                    "/copied-data",
                ]);
                if archive {
                    command.arg("-force_load");
                }
                let result = command
                    .arg(&input)
                    .arg("-o")
                    .arg(t.path("out"))
                    .env("BALD_CACHE", cache)
                    .output()
                    .unwrap();
                assert_success(&result, "copy-hash link");
                String::from_utf8_lossy(&result.stderr).into_owned()
            };
            let mut copied = None;
            for attempt in 0..8 {
                // Retry if process scheduling misses the loader's racy window.
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&input)
                    .unwrap();
                file.write_all_at(&original[original.len() - 1..], original.len() as u64 - 1)
                    .unwrap();
                let cache = t.path(&format!("cache-{size}-{attempt}"));
                let log = link(cache.as_os_str());
                if log.contains(&format!("input-copy-hash: {size} data bytes")) {
                    copied = Some(cache);
                    break;
                }
            }
            let cache = copied.expect("no copy-time digest observed");
            let warm = std::fs::read(t.path("out")).unwrap();
            let null = link(cache.as_os_str());
            assert!(null.contains("null-link:"), "{null}");
            let bytes = std::fs::read(&cache).unwrap();
            let (at, len) = CacheHeader::notes_span(&bytes).unwrap();
            let mut notes = DecodedCacheNotes::decode(&bytes[at..at + len], at).unwrap();
            let mut hash = None;
            for _ in 0..notes.counts.notes {
                let note = notes.cursor.next_note().unwrap();
                if note.path == input.to_str().unwrap() {
                    hash = Some(note.content_hash);
                }
            }
            assert_eq!(hash, Some(probe_hash(&original)));
            link(std::ffi::OsStr::new("0"));
            assert_eq!(warm, std::fs::read(t.path("out")).unwrap());
        }
    }
}
