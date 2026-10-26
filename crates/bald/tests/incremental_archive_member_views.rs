//! A growing foreign member moves a selected member inside the same mapping.
use bald_test_support_incremental::{checked, compile_asm};
use std::process::Command;

#[test]
fn shifted_large_member_views_preserve_native_and_converted_patches() {
    for (triple, word) in [("x86_64-linux-gnu", ".quad"), ("i386-linux-gnu", ".long")] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        compile_asm(
            dir,
            triple,
            "entry",
            &format!(
                ".text\n.globl entry\nentry: ret\n.data\n{word} payload\n.section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
        compile_asm(
            dir,
            triple,
            "selected",
            &format!(
                ".data\n.globl payload\npayload:\n{word} entry\n.fill 32,1,0\n.fill {},1,7\n.section .note.GNU-stack,\"\",@progbits\n",
                6 << 20
            ),
        );
        let stage = |len| {
            std::fs::write(dir.join("metadata.bin"), vec![0; len]).unwrap();
            checked(Command::new("llvm-ar").current_dir(dir).args([
                "rcs",
                "input.a",
                "metadata.bin",
                "selected.o",
            ]));
        };
        let link = |cold: bool| {
            checked(
                Command::new(env!("CARGO_BIN_EXE_bald"))
                    .current_dir(dir)
                    .env("BALD_CACHE", if cold { "0" } else { "cache" })
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "--build-id=none",
                        "-e",
                        "entry",
                        "entry.o",
                        "input.a",
                        "-o",
                        "out",
                    ]),
            )
        };
        stage(2 << 20);
        link(false);
        stage(3 << 20);
        let log = link(false);
        assert!(log.contains("patch-link"), "{triple}: {log}");
        let patched = std::fs::read(dir.join("out")).unwrap();
        assert!(link(false).contains("null-link"));
        link(true);
        assert_eq!(patched, std::fs::read(dir.join("out")).unwrap());
        link(false);
        // Raw member growth without section growth must also remain patchable.
        let mut padded = std::fs::read(dir.join("selected.o")).unwrap();
        padded.extend_from_slice(&[0xa5; 17]);
        std::fs::write(dir.join("selected.o"), padded).unwrap();
        stage(3 << 20);
        let log = link(false);
        assert!(log.contains("patch-link"), "{triple}: {log}");
        let padded_output = std::fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(padded_output, std::fs::read(dir.join("out")).unwrap());
    }
}
