//! Compressed ELF outputs reuse unchanged shards without changing their streams.
use std::path::Path;
use std::process::Command;

fn checked(command: &mut Command) -> String {
    let output = command.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn compile(dir: &Path, triple: &str, name: &str, source: &str, c: bool) {
    let input = format!("{name}.{}", if c { "c" } else { "s" });
    std::fs::write(dir.join(&input), source).unwrap();
    checked(Command::new("clang").current_dir(dir).args([
        "-target",
        triple,
        "-O1",
        "-ffreestanding",
        "-fno-stack-protector",
        "-c",
        &input,
        "-o",
        &format!("{name}.o"),
    ]));
}
fn link(dir: &Path, args: &[&str], fresh: bool) -> String {
    checked(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(dir)
            .args(args)
            .args(["-o", if fresh { "scratch/out" } else { "out" }])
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
fn fresh_equal(dir: &Path, args: &[&str]) {
    link(dir, args, true);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}
fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    temp
}
fn compression(triple: &str) {
    const SHARD: usize = 1 << 20;
    for partial in [false, true] {
        for scheme in ["zlib", "zstd"] {
            let temp = fixture();
            let dir = temp.path();
            let original: Vec<u8> = (0..3 * SHARD + 113).map(|i| (i % 251) as u8).collect();
            for step in 0..5 {
                let mut payload = original.clone();
                if step == 2 {
                    payload[SHARD + 17] ^= 13;
                }
                if step == 3 {
                    payload.extend((payload.len()..payload.len() + SHARD).map(|i| (i % 251) as u8));
                }
                if step == 4 {
                    payload.truncate(SHARD);
                }
                std::fs::write(dir.join("payload"), payload).unwrap();
                compile(
                    dir,
                    triple,
                    "entry",
                    &format!(
                        ".text\n.globl entry\nentry: .byte 0\n.space {}\n.section .debug_blob,\"\",@progbits\n.incbin \"payload\"\n",
                        step * 8192
                    ),
                    false,
                );
                let flag = format!("--compress-debug-sections={scheme}");
                let mut args = vec![
                    "--no-fork",
                    "--threads=1",
                    "--stats",
                    "--incremental",
                    "--build-id=none",
                    "-e",
                    "entry",
                    &flag,
                    "entry.o",
                ];
                if partial {
                    args.push("-r");
                }
                let log = link(dir, &args, false);
                let sections = Command::new("readelf")
                    .current_dir(dir)
                    .args(["-SW", "out"])
                    .output()
                    .unwrap();
                let sections = String::from_utf8(sections.stdout).unwrap();
                let blob = sections
                    .lines()
                    .find(|line| line.contains(" .debug_blob "))
                    .unwrap();
                assert_eq!(
                    blob.split_whitespace().rev().nth(3),
                    Some("C"),
                    "{sections}"
                );
                if step > 0 {
                    let phase = log
                        .lines()
                        .find(|line| line.contains("incremental compression: reused "));
                    assert!(
                        phase.is_some(),
                        "triple={triple} partial={partial} scheme={scheme} step={step}: {log}"
                    );
                    let reused = phase
                        .unwrap()
                        .split("reused ")
                        .nth(1)
                        .unwrap()
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    if step == 1 {
                        assert_eq!(reused, 4, "{log}");
                    }
                    if step == 2 {
                        assert_eq!(reused, 3, "{log}");
                    }
                    if step == 3 {
                        assert!(reused >= 2, "{log}");
                    }
                }
                fresh_equal(dir, &args);
            }
        }
    }
}
#[test]
fn elf64_little_endian_reuses_compression_shards() {
    compression("x86_64-linux-gnu");
}
#[test]
fn elf32_little_endian_reuses_compression_shards() {
    compression("i686-linux-gnu");
}
#[test]
fn elf64_big_endian_reuses_compression_shards() {
    compression("s390x-linux-gnu");
}
#[test]
fn elf32_big_endian_reuses_compression_shards() {
    compression("powerpc-linux-gnu");
}

#[test]
fn relocated_debug_and_custom_sections_reuse_only_unchanged_shards() {
    for custom in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        std::fs::write(dir.join("payload"), vec![7; (3 << 20) + 113]).unwrap();
        let section = if custom { ".payload" } else { ".debug_blob" };
        let flag = if custom {
            "--compress-sections=.payload=zstd"
        } else {
            "--compress-debug-sections=zlib"
        };
        let args = [
            "--no-fork",
            "--threads=1",
            "--incremental",
            "--stats",
            "--build-id=none",
            "-e",
            "entry",
            flag,
            "entry.o",
        ];
        for step in 0..4 {
            compile(
                dir,
                "x86_64-linux-gnu",
                "entry",
                &format!(
                    ".text\n.globl entry\nentry: .byte {}\n.space {}\ntarget: .byte 0\n.section {section},\"\",@progbits\n.quad target\n.incbin \"payload\"\n",
                    step / 2,
                    (step.min(1)) * 8192
                ),
                false,
            );
            let log = link(dir, &args, false);
            if step == 1 {
                // Only the relocated address in the first shard changes.
                assert!(
                    log.contains("compression: reused 3 groups, rebuilt 1 groups"),
                    "{log}"
                );
            }
            fresh_equal(dir, &args);
        }
    }
}

#[test]
fn debug_relocations_follow_symbol_movement_inside_fixed_sections() {
    for separate in [false, true] {
        for icf in [false, true] {
            let temp = fixture();
            let dir = temp.path();
            let debug = ".section .debug_blob,\"\",@progbits\n.quad target\n.fill 3145841,1,7\n";
            if separate {
                compile(dir, "x86_64-linux-gnu", "debug", debug, false);
            }
            let mut args = vec![
                "--no-fork",
                "--threads=1",
                "--incremental",
                "--stats",
                "--build-id=none",
                "-e",
                "entry",
                "--compress-debug-sections=zlib",
                "entry.o",
            ];
            if separate {
                args.push("debug.o");
            }
            if icf {
                args.push("--icf=all");
            }
            for step in 0..4 {
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "entry",
                    &format!(
                        ".text\n.globl entry,target\nentry: .byte {}\n.space {}\ntarget: .byte 0\n.space {}\n{}",
                        step / 2,
                        step % 2,
                        64 - step % 2,
                        if separate { "" } else { debug }
                    ),
                    false,
                );
                link(dir, &args, false);
                fresh_equal(dir, &args);
            }
        }
    }
}

#[test]
fn compressed_debug_observes_symbol_size_only_edits_in_another_object() {
    for incremental in [false, true] {
        for scheme in ["zlib", "zstd"] {
            let temp = fixture();
            let dir = temp.path();
            compile(
                dir,
                "x86_64-linux-gnu",
                "debug",
                ".section .debug_blob,\"\",@progbits\n.long target@SIZE\n.fill 32768,1,7\n",
                false,
            );
            let flag = format!("--compress-debug-sections={scheme}");
            let mut args = vec![
                "--no-fork",
                "--threads=1",
                "--stats",
                "--build-id=none",
                "-e",
                "entry",
                &flag,
                "entry.o",
                "debug.o",
            ];
            if incremental {
                args.push("--incremental");
            }
            for size in [1u32, 2, 3] {
                compile(
                    dir,
                    "x86_64-linux-gnu",
                    "entry",
                    &format!(
                        ".text\n.globl entry,target\nentry: ret\ntarget: ret\n.size target,{size}\n.section .rodata,\"a\",@progbits\n.space 4096\n"
                    ),
                    false,
                );
                link(dir, &args, false);
                fresh_equal(dir, &args);
                let dump = Command::new("readelf")
                    .current_dir(dir)
                    .args(["-z", "-x", ".debug_blob", "out"])
                    .output()
                    .unwrap();
                assert!(
                    dump.status.success(),
                    "{}",
                    String::from_utf8_lossy(&dump.stderr)
                );
                let dump = String::from_utf8(dump.stdout).unwrap();
                let word = dump
                    .lines()
                    .find(|line| line.trim_start().starts_with("0x00000000 "))
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap();
                assert_eq!(word, format!("{size:02x}000000"), "{dump}");
            }
        }
    }
}
