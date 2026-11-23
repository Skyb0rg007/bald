//! Increasing the file allowance must preserve the independent byte budget.
use bald_performance_policy::fast_relink::PRODUCTION;
use bald_test_support_incremental::{checked, compile_asm};
use std::fs;
use std::process::Command;

#[test]
fn an_oversized_candidate_rebuilds_without_bypassing_the_byte_limit() {
    assert_eq!(PRODUCTION.max_rehash_bytes(), 64 << 20);
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(dir, "x86_64-linux-gnu", "entry", ".text\n.globl entry\nentry: ret\n");
    for (name, value) in [("base", 1), ("body", 2)] {
        // The large stripped section keeps this a large-input, small-output
        // test. The allocated payload still changes the resulting bytes.
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.quad entry\n.fill 64,1,{value}\n.section .debug_custom,\"\",@progbits\n.fill {},1,{value}\n",
                PRODUCTION.max_rehash_bytes() + 4096,
            ),
        );
    }
    let link = |cold| {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--incremental",
                    "--stats",
                    "--strip-debug",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "entry.o",
                    "input.o",
                    "-o",
                    if cold { "fresh" } else { "out" },
                ]),
        )
    };
    fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
    link(false);
    let old = fs::read(dir.join("out")).unwrap();
    fs::copy(dir.join("body.o"), dir.join("input.o")).unwrap();
    let log = link(false);
    assert!(log.contains("exceeds the 67108864-byte budget"), "{log}");
    assert!(!log.contains("patch-link"), "{log}");
    let output = fs::read(dir.join("out")).unwrap();
    assert_ne!(old, output);
    link(true);
    assert_eq!(output, fs::read(dir.join("fresh")).unwrap());
    let unchanged = link(false);
    // The inspection budget bounds candidate bytes, not metadata-proved null
    // reuse (docs/compatibility.md, "Parse cache and incremental relinking").
    // A filesystem with coarse timestamps may still require inspection.
    assert!(unchanged.contains("null-link:") || unchanged.contains("exceeds the 67108864-byte budget"), "{unchanged}");
    assert!(!unchanged.contains("patch-link"));
    assert_eq!(output, fs::read(dir.join("out")).unwrap());
    // Identical bytes with a new identity must still respect the independent
    // inspection ceiling instead of hashing an oversized candidate for a null link.
    // Only Unix sees one: on Windows the copy keeps the file and its mtime,
    // and there is no change time in the metadata bald reads.
    fs::copy(dir.join("body.o"), dir.join("input.o")).unwrap();
    let reinspected = link(false);
    if cfg!(unix) {
        assert!(reinspected.contains("exceeds the 67108864-byte budget"), "{reinspected}");
        assert!(!reinspected.contains("null-link:"), "{reinspected}");
    }
    assert!(!reinspected.contains("patch-link:"), "{reinspected}");
    assert_eq!(output, fs::read(dir.join("out")).unwrap());
}
