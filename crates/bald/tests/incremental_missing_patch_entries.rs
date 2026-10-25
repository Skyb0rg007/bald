//! Missing ELF patch records must preserve known-hash null reuse and full output.
use std::process::Command;

#[test]
fn local_only_inputs_keep_null_reuse_and_rebuild_resized_bodies() {
    for bytes in [64, 8 << 20] {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        bald_test_support_incremental::compile_asm(
            dir,
            "x86_64-linux-gnu",
            "entry",
            ".text\n.globl entry\nentry: ret\n",
        );
        for (name, length, value) in [("base", bytes, 3), ("grown", bytes + 16, 5)] {
            bald_test_support_incremental::compile_asm(
                dir,
                "x86_64-linux-gnu",
                name,
                &format!(".data\n.local payload\npayload:\n.fill {length},1,{value}\n"),
            );
        }
        let link = |cold: bool| {
            let output = Command::new(env!("CARGO_BIN_EXE_bald"))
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
                    "input.o",
                    "-o",
                    "out",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stderr).unwrap()
        };
        std::fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        link(false);
        if bytes == 64 {
            // No parse/patch record is retained for this local-only input, but
            // its known digest must still permit a same-content timestamp repair.
            std::fs::copy(dir.join("base.o"), dir.join("input.o")).unwrap();
            let log = link(false);
            assert!(log.contains("null-link"), "{log}");
        }
        std::fs::copy(dir.join("grown.o"), dir.join("input.o")).unwrap();
        let log = link(false);
        assert!(log.contains("fast relink declined"), "{log}");
        let incremental = std::fs::read(dir.join("out")).unwrap();
        link(true);
        assert_eq!(incremental, std::fs::read(dir.join("out")).unwrap());
    }
}
