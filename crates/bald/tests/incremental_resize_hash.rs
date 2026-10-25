//! Resize preflight must preserve successful proofs and raw input digests.
use bald_input_cache_format::CacheHeader;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_fingerprint::probe_hash;
use bald_test_support_incremental::{checked, compile_asm};
use std::path::Path;
use std::process::Command;

fn assert_digests(dir: &Path, variant: &str, changed: usize) {
    let bytes = std::fs::read(dir.join("cache")).unwrap();
    let (offset, len) = CacheHeader::notes_span(&bytes).unwrap();
    let notes = DecodedCacheNotes::decode(&bytes[offset..offset + len], offset).unwrap();
    let expected = probe_hash(&std::fs::read(dir.join(format!("{variant}.o"))).unwrap());
    let mut matched = 0;
    for note in notes.into_notes() {
        if (0..changed).any(|i| note.path == format!("input-{i}.o")) {
            assert_eq!(note.content_hash, expected, "{}", note.path);
            matched += 1;
        }
    }
    assert_eq!(matched, changed);
}

#[test]
fn resized_patches_publish_digests_and_following_timestamp_repairs_stay_null() {
    // Preserve owned/mapped and parallel proofs, including discarded sections.
    for (size, count, changed, discarded) in [
        (4096, 1, 1, false),
        (6 << 20, 1, 1, false),
        (4096, 64, 32, false),
        (4096, 1, 1, true),
        (6 << 20, 1, 1, true),
        (4096, 64, 32, true),
    ] {
        for incremental in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "entry",
                ".text\n.globl entry\nentry: ret\n.section .note.GNU-stack,\"\",@progbits\n",
            );
            for (name, len, value) in [
                ("base", size, 1),
                ("grown", size + 16, 2),
                ("body", size + 16, 3),
            ] {
                compile_asm(
                    dir,
                    "x86_64-linux-gnu",
                    name,
                    &format!(
                        ".section .text.edit,\"ax\",@progbits\n.quad entry\n.fill 32,1,0x90\nmov ${value},%eax\nret\n.fill {len},1,0x90\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
            }
            let inputs: Vec<_> = (0..count).map(|i| format!("input-{i}.o")).collect();
            std::fs::write(dir.join("inputs.rsp"), inputs.join("\n")).unwrap();
            let stage = |variant: &str, files: usize| {
                for input in &inputs[..files] {
                    std::fs::copy(dir.join(format!("{variant}.o")), dir.join(input)).unwrap();
                }
            };
            let link = |cold: bool| {
                let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
                command
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" });
                if incremental {
                    command.arg("--incremental");
                }
                if discarded {
                    command.arg("--gc-sections");
                }
                checked(command.args([
                    "--no-fork",
                    if count > 1 {
                        "--threads=4"
                    } else {
                        "--threads=1"
                    },
                    "--stats",
                    "--build-id=none",
                    "-e",
                    "entry",
                    "entry.o",
                    "@inputs.rsp",
                    "-o",
                    "out",
                ]))
            };
            stage("base", count);
            link(false);
            for variant in ["grown", "body", "base"] {
                stage(variant, changed);
                let log = link(false);
                let should_patch = incremental || discarded || variant == "body";
                assert_eq!(
                    log.contains("patch-link"),
                    should_patch,
                    "size={size}, count={count}, incremental={incremental}, discarded={discarded}, {variant}: {log}"
                );
                if should_patch {
                    assert_digests(dir, variant, changed);
                    // Force content verification instead of relying on unchanged times.
                    stage(variant, changed);
                    let log = link(false);
                    assert!(log.contains("null-link"), "{log}");
                }
                let patched = std::fs::read(dir.join("out")).unwrap();
                link(true);
                assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
                // Restore a cache generation for the output the next edit will patch.
                link(false);
            }
            // File growth without section growth must remain patchable.
            let mut padded = std::fs::read(dir.join("base.o")).unwrap();
            padded.extend_from_slice(&[0xa5; 17]);
            std::fs::write(dir.join("padded.o"), padded).unwrap();
            stage("padded", changed);
            let log = link(false);
            assert!(log.contains("patch-link"), "{log}");
            assert_digests(dir, "padded", changed);
            stage("padded", changed);
            assert!(link(false).contains("null-link"));
            let patched = std::fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
        }
    }
}
