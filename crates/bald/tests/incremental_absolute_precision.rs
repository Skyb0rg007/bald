//! Reuse must follow the dependencies of a phase or relocation form.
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
fn relocated(log: &str) -> usize {
    log.lines()
        .filter_map(|l| l.split(" bytes; ").nth(1))
        .filter_map(|v| v.split_whitespace().next()?.parse::<usize>().ok())
        .sum()
}
fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("scratch")).unwrap();
    temp
}
fn absolute_fields(triple: &str, relative: bool) {
    let temp = fixture();
    let dir = temp.path();
    compile(
        dir,
        triple,
        "entry",
        if relative {
            ".text\n.globl entry\nentry: call target; ret\n"
        } else {
            ".text\n.globl entry\nentry: ret\n.data\n.rva target\n"
        },
        false,
    );
    for step in 0..4 {
        let base = 0x10000000_u64 + step * 0x10000;
        let target = base + 0x2000 + if step == 2 { 16 } else { 0 };
        compile(
            dir,
            triple,
            "target",
            &format!(".globl target\n.set target,{target}\n"),
            false,
        );
        let base_arg = format!("/base:{base}");
        let args = [
            "--no-fork",
            "--stats",
            "/incremental",
            "/release",
            "/timestamp:0",
            "/entry:entry",
            "/subsystem:console",
            "/nodefaultlib",
            &base_arg,
            "entry.o",
            "target.o",
        ];
        let log = link(dir, &args, false);
        if step == 1 || step == 3 {
            assert_eq!(relocated(&log), 1, "step={step}: {log}");
        }
        if step == 2 {
            assert_eq!(relocated(&log), 0, "{log}");
        }
        fresh_equal(dir, &args);
    }
}
#[test]
fn amd64_absolute_rel32_uses_the_effective_displacement() {
    absolute_fields("x86_64-pc-windows-msvc", true);
}
#[test]
fn i386_absolute_rel32_uses_the_effective_displacement() {
    absolute_fields("i686-pc-windows-msvc", true);
}
#[test]
fn amd64_absolute_rva_uses_the_effective_address() {
    absolute_fields("x86_64-pc-windows-msvc", false);
}
#[test]
fn i386_absolute_rva_uses_the_effective_address() {
    absolute_fields("i686-pc-windows-msvc", false);
}
#[test]
fn arm64_absolute_rva_uses_the_effective_address() {
    absolute_fields("aarch64-pc-windows-msvc", false);
}
