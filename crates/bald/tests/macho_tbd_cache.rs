//! Raw stub rows are reused only for the same bytes, target and parse mode.
#![cfg(unix)]
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn warm_stub_rows_match_cold_and_invalidate_changed_content_targets_and_modes() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    std::fs::create_dir(t.path("fresh")).unwrap();
    let unused = (0..6000)
        .map(|i| format!("_unused_{i:05}"))
        .collect::<Vec<_>>()
        .join(", ");
    let stub = |weak| {
        let symbols = if weak {
            unused.clone()
        } else {
            format!("_api, {unused}")
        };
        let weak = if weak {
            "    weak-symbols: [ _api ]\n"
        } else {
            ""
        };
        let bytes = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\ninstall-name: '/usr/lib/libcache-test.dylib'\ncurrent-version: 2\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n    symbols: [ {symbols} ]\n{weak}...\n"
        );
        assert!(bytes.len() > 64 << 10);
        std::fs::write(t.path("stub.tbd"), bytes).unwrap();
    };
    let rows = || {
        std::fs::read_dir(t.path("."))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("cache.macho-tbd-")
                    && p.extension().is_none_or(|e| e != "resolved")
            })
            .collect::<BTreeSet<PathBuf>>()
    };
    for (target, arch, call) in [
        ("arm64-apple-macos11", "arm64", "b _api"),
        ("x86_64-apple-macos11", "x86_64", "jmp _api"),
    ] {
        let stage = |extra, imports| {
            t.cc_for(
                target,
                "entry.s",
                &format!(
                    ".text\n.globl _call\n_call: {}\n{}\n.subsections_via_symbols\n",
                    if imports { call } else { "ret" },
                    if extra { ".rept 16\nnop\n.endr" } else { "" }
                ),
            )
        };
        let link = |input: &std::path::Path, cold| {
            let result = Command::new(env!("CARGO_BIN_EXE_bald"))
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "-dylib",
                    "-arch",
                    arch,
                    "-platform_version",
                    "macos",
                    "11",
                    "11",
                    "-install_name",
                    "/stub-cache",
                    "-dylib_file",
                    "/unused:/unused",
                ])
                .arg(input)
                .arg(t.path("stub.tbd"))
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
            assert_success(&result, "stub-cache link");
            String::from_utf8_lossy(&result.stderr).into_owned()
        };
        let compare = |input: &std::path::Path| {
            let warm = std::fs::read(t.path("out")).unwrap();
            link(input, true);
            assert!(warm == std::fs::read(t.path("fresh/out")).unwrap());
        };
        stub(false);
        let before = rows();
        let input = stage(false, true);
        link(&input, false);
        let after = rows();
        let new: Vec<_> = after.difference(&before).collect();
        assert_eq!(new.len(), 1);
        let row = new[0];
        let held = std::fs::File::open(row).unwrap();
        let inode = held.metadata().unwrap().ino();
        let input = stage(true, true);
        let log = link(&input, false);
        assert!(!log.contains("patch-link:"), "{log}");
        assert_eq!(
            std::fs::metadata(row).unwrap().ino(),
            inode,
            "warm parse must reuse the row"
        );
        compare(&input);
        // A corrupted payload must miss even though its file name still
        // names exactly these source bytes and this target.
        let good = std::fs::read(row).unwrap();
        let mut corrupt = good.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::write(row, corrupt).unwrap();
        let input = stage(false, true);
        link(&input, false);
        assert_eq!(std::fs::read(row).unwrap(), good);
        assert_ne!(std::fs::metadata(row).unwrap().ino(), inode);
        compare(&input);
        stub(true);
        let previous = rows();
        link(&input, false);
        assert_eq!(
            rows().difference(&previous).count(),
            1,
            "changed stub needs a new row"
        );
        compare(&input);
        let previous = rows();
        let input = stage(false, false);
        link(&input, false);
        assert_eq!(
            rows().difference(&previous).count(),
            1,
            "metadata mode needs its own row"
        );
        compare(&input);
    }
}
