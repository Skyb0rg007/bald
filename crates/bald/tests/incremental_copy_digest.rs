//! Fused copies and unselected/discarded data keep the raw input hash contract.
use bald_input_cache_format::CacheHeader;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_fingerprint::probe_hash;
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn large_data_digests_survive_resize_and_following_timestamp_repairs() {
    exercise_data_digests(6 << 20);
}

#[test]
fn medium_data_digests_survive_resize_and_following_timestamp_repairs() {
    exercise_data_digests(1 << 20);
}

fn exercise_data_digests(bytes: usize) {
    for archive in [false, true] {
        for discarded in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            let reference = if archive && !discarded {
                ".data\n.quad payload\n"
            } else {
                ""
            };
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "entry",
                &format!(
                    ".text\n.globl entry\nentry: ret\n{reference}.section .note.GNU-stack,\"\",@progbits\n"
                ),
            );
            for (name, size, value) in [("base", bytes, 1), ("grown", bytes + 16, 2)] {
                compile_asm(
                    dir,
                    "x86_64-linux-gnu",
                    name,
                    &format!(
                        ".data\n.globl payload\npayload:\n.quad entry\n.fill {size},1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
                if archive {
                    std::fs::copy(dir.join(format!("{name}.o")), dir.join("member.o")).unwrap();
                    checked(Command::new("llvm-ar").current_dir(dir).args([
                        "rcs",
                        &format!("{name}.a"),
                        "member.o",
                    ]));
                }
            }
            let extension = if archive { "a" } else { "o" };
            let input = format!("input.{extension}");
            let stage = |variant| {
                std::fs::copy(dir.join(format!("{variant}.{extension}")), dir.join(&input))
                    .unwrap();
            };
            let link = |cold| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
                command
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" });
                if discarded {
                    command.arg("--gc-sections");
                }
                checked(command.args([
                    "--no-fork",
                    "--threads=1",
                    "--build-id=none",
                    "--stats",
                    "-e",
                    "entry",
                    "entry.o",
                    &input,
                    "-o",
                    "out",
                ]))
            };
            stage("base");
            link(false);
            stage("grown");
            link(false);
            let cached = std::fs::read(dir.join("cache")).unwrap();
            let (offset, len) = CacheHeader::notes_span(&cached).unwrap();
            let notes = DecodedCacheNotes::decode(&cached[offset..offset + len], offset).unwrap();
            let note = notes.into_notes().find(|n| n.path == input).unwrap();
            // A settled large read may omit a digest. Every recorded digest
            // must retain its raw-file meaning, including an uncopied archive.
            if note.content_hash != 0 {
                assert_eq!(
                    note.content_hash,
                    probe_hash(&std::fs::read(dir.join(&input)).unwrap())
                );
            }
            let expected = std::fs::read(dir.join("out")).unwrap();
            stage("grown");
            let log = link(false);
            if note.content_hash != 0 {
                assert!(log.contains("null-link"), "{log}");
            }
            assert!(link(false).contains("null-link"));
            link(true);
            assert_eq!(expected, std::fs::read(dir.join("out")).unwrap());
        }
    }
}

#[test]
fn unchanged_small_fingerprints_follow_shifted_jobs_and_symbol_tables() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (name, symbol, size, value, symbol_size) in [
        ("base", 0, 4096, 1, 4096),
        ("grown", 0, 8192, 1, 8192),
        ("second", 1, 4096, 2, 4096),
        ("body", 1, 4096, 9, 4096),
        ("third", 2, 4096, 3, 4096),
        ("size", 2, 4096, 3, 2048),
    ] {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(
                ".data\n.globl payload{symbol}\n.type payload{symbol},@object\npayload{symbol}:\n.quad entry\n.fill {size},1,{value}\n.size payload{symbol},{symbol_size}\n"
            ),
        );
    }
    let stage = |name: &str, input: &str| {
        std::fs::copy(dir.join(format!("{name}.o")), dir.join(input)).unwrap();
    };
    let link = |cold| {
        checked(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" })
                .args([
                    "--no-fork",
                    "--threads=1",
                    "--build-id=none",
                    "--stats",
                    "-e",
                    "entry",
                    "entry.o",
                    "input0.o",
                    "input1.o",
                    "input2.o",
                    "-o",
                    "out",
                ]),
        )
    };
    stage("base", "input0.o");
    stage("second", "input1.o");
    stage("third", "input2.o");
    std::thread::sleep(std::time::Duration::from_millis(50));
    link(false);
    for (name, input) in [
        ("grown", "input0.o"),
        ("body", "input1.o"),
        ("size", "input2.o"),
    ] {
        stage(name, input);
        link(false);
        let expected = std::fs::read(dir.join("out")).unwrap();
        assert!(link(false).contains("null-link"));
        link(true);
        assert_eq!(expected, std::fs::read(dir.join("out")).unwrap(), "{name}");
    }
}
