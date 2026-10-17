//! Whole reachability/folding plans survive unrelated native data geometry.
use std::path::Path;
use std::process::Command;
fn checked(cmd: &mut Command) -> String {
    let output = cmd.env("DEBUGINFOD_URLS", "").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stderr).unwrap()
}
fn link(dir: &Path, pe: bool, fresh: bool) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bald"));
    cmd.current_dir(dir)
        .args(["--no-fork", "--threads=1", "--stats"]);
    if pe {
        cmd.args([
            "/incremental",
            "/release",
            if std::fs::read(dir.join("input.o"))
                .unwrap()
                .starts_with(&[0x4c, 0x01])
            {
                "/entry:_entry"
            } else {
                "/entry:entry"
            },
            "/subsystem:console",
            "/nodefaultlib",
            "/timestamp:0",
            "/opt:ref,icf",
        ]);
    } else {
        cmd.args([
            "--incremental",
            "--gc-sections",
            "--icf=all",
            "--build-id=none",
            "-e",
            "entry",
        ]);
    }
    checked(
        cmd.args(["input.o", "-o", if fresh { "scratch/out" } else { "out" }])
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
fn run(triple: &str, pe: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    for (step, (size, value, multiplier, edge)) in [
        (2, 7, 3, false),
        (16, 7, 3, false),
        (32, 9, 3, false),
        (32, 9, 4, false),
        (32, 9, 4, true),
        (2, 7, 3, false),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(dir.join("input.c"),format!("int values[{size}]={{{value},9}}; int extra=19; __attribute__((noinline)) int first(int x){{return x*3;}} __attribute__((noinline)) int second(int x){{return x*{multiplier};}} int entry(void){{return first(values[0])+second(values[1]){};}}",if edge {"+extra"} else {""})).unwrap();
        checked(Command::new("clang").current_dir(dir).args([
            "-target",
            triple,
            "-O1",
            "-ffunction-sections",
            "-fdata-sections",
            "-c",
            "input.c",
            "-o",
            "input.o",
        ]));
        let log = link(dir, pe, false);
        if step == 1 || step == 2 || step == 3 || step == 5 {
            assert!(
                log.contains("incremental gc: reused 1 groups, rebuilt 0 groups"),
                "{triple}, step={step}: {log}"
            );
        }
        if pe && (step == 1 || step == 2 || step == 5) {
            assert!(
                log.contains("incremental icf: reused 1 groups, rebuilt 0 groups"),
                "{log}"
            );
        }
        if step == 4 {
            assert!(
                log.contains("incremental gc: reused 0 groups, rebuilt 1 groups"),
                "changed graph must miss: {log}"
            );
        }
        if pe && step == 3 {
            assert!(
                log.contains("incremental icf: reused 0 groups, rebuilt 1 groups"),
                "changed candidate must miss: {log}"
            );
        }
        link(dir, pe, true);
        assert_eq!(
            std::fs::read(dir.join("out")).unwrap(),
            std::fs::read(dir.join("scratch/out")).unwrap()
        );
    }
}
#[test]
fn elf_gc_ignores_data_geometry() {
    run("x86_64-linux-gnu", false);
}
#[test]
fn elf32_gc_ignores_data_geometry() {
    run("i386-linux-gnu", false);
}
#[test]
fn elf_big_endian_gc_ignores_data_geometry() {
    run("aarch64_be-linux-gnu", false);
}
#[test]
fn pe_x64_gc_and_icf_ignore_data_geometry() {
    run("x86_64-pc-windows-msvc", true);
}
#[test]
fn pe_arm64_gc_and_icf_ignore_data_geometry() {
    run("aarch64-pc-windows-msvc", true);
}
#[test]
fn pe_i386_gc_and_icf_ignore_data_geometry() {
    run("i686-pc-windows-msvc", true);
}
