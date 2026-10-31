//! Uniform-window proofs must fall back and rearm across edits to their inputs.
use bald_input_fingerprint::fingerprint;
use bald_test_support_incremental::{checked, compile_asm};
use std::{fs, process::Command};

#[test]
fn cached_windows_keep_real_execution_and_full_link_bytes_through_protected_edits() {
    for (incremental, width) in [(false, 4), (true, 4), (false, 8), (true, 8)] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: movzbl value(%rip),%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        let stride = width + 8;
        let stage = |value, protected, addend| {
            let field = if width == 4 {
                format!(".long entry+{addend} - .")
            } else {
                format!(".quad entry+{addend}")
            };
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "input",
                &format!(
                    ".data\n.globl value\n.rept 64\n{field}\n.byte {value}\n.space 7\n.endr\n{field}\nvalue: .byte {value}\n.space 7\n.fill 64,1,{value}\n.section .note.GNU-stack,\"\",@progbits\n"
                ),
            );
            if protected {
                let mut bytes = fs::read(dir.join("input.o")).unwrap();
                let fp = fingerprint(&bytes).unwrap();
                let body = fp
                    .secs
                    .iter()
                    .find(|s| s.eligible && s.rela.is_some())
                    .unwrap()
                    .body;
                bytes[body.offset + 64 * stride] ^= 1;
                fs::write(dir.join("input.o"), bytes).unwrap();
            }
        };
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            if incremental {
                command.arg("--incremental");
            }
            checked(command.args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
                "input.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        stage(1, false, 0);
        link(false);
        for (value, protected, addend, patch) in [
            (2, false, 0, true),
            (3, true, 0, false),
            (4, false, 0, false),
            (5, false, 0, true),
            (6, false, 1, false),
            (7, false, 0, false),
            (8, false, 0, true),
        ] {
            stage(value, protected, addend);
            let log = link(false);
            assert_eq!(
                log.contains("patch-link"),
                patch,
                "incremental={incremental}, value={value}: {log}"
            );
            assert!(!log.contains("null-link"), "{log}");
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(value)
            );
            let expected = fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(expected, fs::read(dir.join("fresh")).unwrap());
            assert!(link(false).contains("null-link"));
        }
        // The enclosing patch digest covers the optional proof bytes too.
        let mut cache = fs::read(dir.join("cache")).unwrap();
        let magic = cache
            .windows(8)
            .position(|bytes| {
                bytes
                    == if width == 4 {
                        b"BWIN002\0"
                    } else {
                        b"BWIN001\0"
                    }
            })
            .expect("uniform-window proof was recorded");
        cache[magic - 24] ^= 1;
        fs::write(dir.join("cache"), cache).unwrap();
        stage(9, false, 0);
        let log = link(false);
        assert!(
            !log.contains("patch-link") && !log.contains("null-link"),
            "{log}"
        );
        let expected = fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(expected, fs::read(dir.join("fresh")).unwrap());
        assert_eq!(
            Command::new(dir.join("out")).status().unwrap().code(),
            Some(9)
        );
        stage(10, false, 0);
        assert!(link(false).contains("patch-link"));
        let expected = fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(expected, fs::read(dir.join("fresh")).unwrap());
    }
}

#[test]
fn certified_size32_windows_preserve_cross_object_size_dependencies() {
    for incremental in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: mov reference(%rip),%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        let link = |cold| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .current_dir(dir)
                .env("BALD_CACHE", if cold { "0" } else { "cache" });
            if incremental {
                command.arg("--incremental");
            }
            checked(command.args([
                "--no-fork",
                "--threads=1",
                "--stats",
                "--build-id=none",
                "-e",
                "entry",
                "entry.o",
                "provider.o",
                "observer.o",
                "-o",
                if cold { "fresh" } else { "out" },
            ]))
        };
        for (step, (size, gap, patch)) in [
            (1, 1, false),
            (1, 2, true),
            (2, 3, false),
            (2, 4, true),
            (3, 5, false),
        ]
        .into_iter()
        .enumerate()
        {
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "provider",
                &format!(
                    ".text\n.globl foo\n.type foo,@function\nfoo: ret\n.space 63\n.size foo,{size}\n.section .note.GNU-stack,\"\",@progbits\n"
                ),
            );
            compile_asm(
                dir,
                "x86_64-linux-gnu",
                "observer",
                &format!(
                    ".data\n.globl reference\nreference: .rept 65\n.long foo@SIZE\n.byte {gap}\n.space 7\n.endr\n.section .note.GNU-stack,\"\",@progbits\n"
                ),
            );
            let log = link(false);
            if step != 0 {
                assert_eq!(log.contains("patch-link"), patch, "{log}");
            }
            assert_eq!(
                Command::new(dir.join("out")).status().unwrap().code(),
                Some(size)
            );
            let expected = fs::read(dir.join("out")).unwrap();
            link(true);
            assert_eq!(expected, fs::read(dir.join("fresh")).unwrap());
            assert!(
                fs::read(dir.join("cache"))
                    .unwrap()
                    .windows(8)
                    .any(|w| w == b"BWIN002\0")
            );
        }
    }
}
