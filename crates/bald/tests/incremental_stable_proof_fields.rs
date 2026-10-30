//! Metadata-only proof refreshes keep their validated checksum, not stale data.
#![cfg(all(target_arch = "x86_64", target_os = "linux"))]

use bald_input_cache_format::{CacheEntryRecord, CacheHeader};
use bald_test_support_incremental::{checked, compile_asm};
use std::fs;
use std::path::Path;
use std::process::Command;

fn proof(dir: &Path) -> (Vec<u8>, u32, usize) {
    let bytes = fs::read(dir.join("cache")).unwrap();
    let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    let u32_at = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    // load() deliberately binds a cache to its producing executable. Inspect
    // fixed wire fields here, and use the codec's reseal to check its checksum.
    for index in 0..u64_at(16) {
        let at = CacheHeader::data_offset(index).unwrap();
        let path = u64_at(at);
        if &bytes[path..path + u32_at(at + 8) as usize] != b"input.o" {
            continue;
        }
        let offset = u64_at(at + 136);
        let len = u32_at(at + 144) as usize;
        let check_at = CacheEntryRecord::patch_check_field_offset(
            CacheEntryRecord::mtime_field_offset(at).unwrap(),
        );
        let mut resealed = bytes.clone();
        CacheEntryRecord::seal_at(&mut resealed, index, None).unwrap();
        assert_eq!(
            &bytes[check_at..check_at + 4],
            &resealed[check_at..check_at + 4]
        );
        return (
            bytes[offset..offset + len].to_vec(),
            u32_at(check_at),
            offset,
        );
    }
    panic!("input.o proof missing");
}

#[test]
fn unchanged_proof_hashes_preserve_checksums_and_still_refuse_corruption() {
    for incremental in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: movzbl payload(%rip),%edi; mov $60,%eax; syscall\n",
        );
        let stage = |value| {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "input",
                &format!(
                    ".data\n.quad entry\n.globl payload\npayload: .byte {value}\n.space 128\n"
                ),
            );
        };
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            command.args(["--no-fork", "--threads=1", "--stats", "--build-id=none"]);
            if incremental {
                command.arg("--incremental");
            }
            checked(command.args([
                "-e",
                "entry",
                "entry.o",
                "input.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        let fresh_equal = |value| {
            link(true);
            assert_eq!(
                fs::read(dir.join("out")).unwrap(),
                fs::read(dir.join("fresh")).unwrap()
            );
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(value)
            );
        };
        stage(1);
        link(false);
        let mut before = proof(dir);
        for value in [2, 3] {
            stage(value);
            let log = link(false);
            assert!(log.contains("patch-link"), "{log}");
            let after = proof(dir);
            if incremental {
                assert_ne!(after.0, before.0, "stored body hash must refresh");
                assert_ne!(after.1, before.1, "changed proof must be resealed");
            } else {
                assert_eq!(
                    after.0, before.0,
                    "output-compared proof bytes stay identical"
                );
                assert_eq!(after.1, before.1, "unchanged proof keeps its checksum");
            }
            fresh_equal(value);
            assert!(link(false).contains("null-link"));
            before = after;
        }
        // A body edit must not make an already damaged proof reusable.
        let mut cache = fs::read(dir.join("cache")).unwrap();
        cache[before.2 + before.0.len() - 1] ^= 128;
        fs::write(dir.join("cache"), cache).unwrap();
        stage(4);
        let log = link(false);
        assert!(
            !log.contains("patch-link") && !log.contains("null-link"),
            "{log}"
        );
        fresh_equal(4);
        proof(dir);
        assert!(link(false).contains("null-link"));
    }
}
