//! Data-in-code metadata follows changed and replaced atoms on the patch path.
use std::path::Path;
use std::process::Command;
fn checked(cmd: &mut Command) -> String {
    let out = cmd.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stderr).unwrap()
}
fn link(dir: &Path, arm: bool, fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args([
                "--no-fork",
                "--threads=1",
                "--incremental",
                "--stats",
                "-arch",
                if arm { "arm64" } else { "x86_64" },
                "-dylib",
                "-platform_version",
                "macos",
                "11",
                "11",
                "-install_name",
                "/test/dic.dylib",
                "-e",
                "_entry",
                "fixed.o",
                "input.o",
                "-o",
                if fresh { "scratch/out" } else { "out" },
            ])
            .env(
                "BALD_CACHE",
                if fresh {
                    "0".into()
                } else {
                    dir.join("cache").into_os_string()
                },
            ),
    )
}
fn run(arm: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    std::fs::write(dir.join("fixed.s"), ".text\n.globl _fixed\n_fixed: ret\n.data_region jt8\n.byte 0x22\n.end_data_region\n.subsections_via_symbols\n").unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        if arm {
            "arm64-apple-macos11"
        } else {
            "x86_64-apple-macos11"
        },
        "-c",
        "fixed.s",
        "-o",
        "fixed.o",
    ]));
    for (step, (region, count)) in [
        ("", 0),
        ("jt32", 1),
        ("jt16", 2),
        ("jt32", 3),
        ("jt32", 17),
        ("", 0),
        ("jt32", 1),
    ]
    .into_iter()
    .enumerate()
    {
        let data = if count == 0 {
            String::new()
        } else {
            format!(
                ".data_region {region}\n{}.end_data_region\n",
                ".long 0x11111111\n".repeat(count)
            )
        };
        std::fs::write(
            dir.join("input.s"),
            format!(".text\n.globl _entry\n_entry: ret\n{data}.subsections_via_symbols\n"),
        )
        .unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target",
            if arm {
                "arm64-apple-macos11"
            } else {
                "x86_64-apple-macos11"
            },
            "-c",
            "input.s",
            "-o",
            "input.o",
        ]));
        let log = link(dir, arm, false);
        if step > 0 {
            assert!(log.contains("patch-link"), "arm={arm} step={step}: {log}");
        }
        link(dir, arm, true);
        let warm = std::fs::read(dir.join("out")).unwrap();
        let fresh = std::fs::read(dir.join("scratch/out")).unwrap();
        let entries = |bytes: &[u8]| {
            data_in_code(bytes)
                .as_chunks::<8>()
                .0
                .iter()
                .map(|entry| {
                    let offset = u32::from_le_bytes(entry[..4].try_into().unwrap()) as usize;
                    let len = u16::from_le_bytes(entry[4..6].try_into().unwrap()) as usize;
                    let kind = u16::from_le_bytes(entry[6..].try_into().unwrap());
                    let prefix = if arm { 4 } else { 1 };
                    (len, kind, bytes[offset - prefix..offset + len].to_vec())
                })
                .collect::<Vec<_>>()
        };
        // Re-placement keeps historical slack and public thunks. Compare
        // each current data span, its kind/length and preceding return bytes
        // against the fresh image, independent of the retained file positions.
        let a = entries(&warm);
        let b = entries(&fresh);
        assert!(a == b, "arm={arm} step={step}: data-in-code differs");
        assert_eq!(a.len(), 1 + usize::from(count > 0));
    }
}
fn data_in_code(bytes: &[u8]) -> Vec<u8> {
    let word = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let mut at = 32;
    for _ in 0..word(16) {
        if word(at) == 0x29 {
            return bytes[word(at + 8)..][..word(at + 12)].to_vec();
        }
        at += word(at + 4);
    }
    panic!("missing LC_DATA_IN_CODE");
}

#[test]
fn x86_data_in_code_transitions() {
    run(false);
}
#[test]
fn arm_data_in_code_transitions() {
    run(true);
}
