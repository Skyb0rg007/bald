//! Raw copies and relocation-free resized contributions agree with cold links.
use std::process::Command;

#[test]
fn raw_structural_relinks_and_timestamp_churn_agree_with_cold_links() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    for (name, size, value) in [("base", 32, 7), ("body", 32, 9), ("resized", 64, 7)] {
        bald_test_support_incremental::compile_asm(
            dir,
            "x86_64-linux-gnu",
            name,
            &format!(".data\n.local payload\npayload:\n.fill {size},1,{value}\n"),
        );
    }
    bald_test_support_incremental::compile_asm(
        dir,
        "x86_64-linux-gnu",
        "entry",
        ".text\n.globl entry\nentry: ret\n",
    );
    let inputs: Vec<_> = (0..129).map(|i| format!("input-{i}.o")).collect();
    let stage = |variant: &str| {
        for input in &inputs {
            std::fs::copy(dir.join(format!("{variant}.o")), dir.join(input)).unwrap();
        }
    };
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
            ])
            .args(&inputs)
            .args(["-o", "out"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stderr).unwrap()
    };
    stage("base");
    link(false);
    stage("base");
    let churn = link(false);
    assert!(churn.contains("null-link"), "{churn}");
    stage("base");
    for input in &inputs[..8] {
        std::fs::copy(dir.join("body.o"), dir.join(input)).unwrap();
    }
    std::fs::copy(dir.join("resized.o"), dir.join(&inputs[8])).unwrap();
    let declined = link(false);
    assert!(declined.contains("fast relink declined"), "{declined}");
    let incremental = std::fs::read(dir.join("out")).unwrap();
    link(true);
    assert_eq!(incremental, std::fs::read(dir.join("out")).unwrap());
}
