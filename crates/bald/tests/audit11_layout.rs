#![cfg(target_os = "linux")]
//! Round-11 audit findings for program-header and segment layout without
//! custom linker scripts (`-T*` placement options, page sizes, RELRO), in
//! the GNU and ld.lld personalities, compared with GNU ld 2.44 and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) {
    run_ok(Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args), personality);
}

/// Value of every defined symbol called `name` in the static symbol table.
fn symbol(file: &Path, name: &str) -> Option<u64> {
    let out = run_ok(Command::new("nm").arg(file), "nm");
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (value, _kind, symbol) = (fields.next()?, fields.next()?, fields.next()?);
        (symbol == name).then(|| u64::from_str_radix(value, 16).ok()).flatten()
    })
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The classic script-less firmware link `ld -Ttext=<flash> -Tdata=<RAM>`
/// (Cortex-M/RISC-V/AArch64 tutorials and small boot programs; also any
/// freestanding x86-64 program) for code whose only writable state is
/// zero-initialised (`.bss`, no `.data`): GNU ld 2.44 (x86-64, and 2.44/2.42
/// for aarch64, riscv64, arm) evaluates the default script's `.data`
/// statement at the `-Tdata` address even though `.data` is empty and
/// discarded, so `.bss` follows it in RAM (`buf` = 0x20000000, `counter` =
/// 0x20000040, `_edata` inside the image). bald's GNU personality ignores
/// `-Tdata` (and `--section-start=.data=`, and likewise
/// `--section-start=.rodata=` for a following `.data`) when the named section
/// has no input: `.bss` stays right after the read-only data in the flash
/// region (`buf` = 0x8002000) and `_edata` becomes 0. On the target every
/// store to a global faults or is lost, and the symbol map differs.
/// (The ld.lld personality matches LLD 23, which applies `-Tdata` only to a
/// non-empty `.data`.)
#[test]
fn gnu_tdata_without_data_input_still_places_following_bss() {
    if !available("gcc") || !available("nm") {
        eprintln!("skipping: gcc or nm missing");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let source = dir.path().join("fw.c");
    std::fs::write(
        &source,
        "static const char msg[] = \"hi\";\nunsigned counter;\nunsigned buf[16];\n\
         void _start(void){ for (int i = 0; i < 16; i++) buf[i] = msg[i & 1]; counter++; for (;;); }\n",
    )
    .expect("write source");
    run_ok(
        Command::new("gcc")
            .args(["-O1", "-ffreestanding", "-nostdlib", "-fno-pic", "-fno-stack-protector", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(dir.path().join("fw.o")),
        "gcc",
    );
    bald_ok(dir.path(), "ld", &["-Ttext=0x8000000", "-Tdata=0x20000000", "fw.o", "-o", "fw"]);
    let out = dir.path().join("fw");
    let buf = symbol(&out, "buf").expect("buf defined");
    let counter = symbol(&out, "counter").expect("counter defined");
    let edata = symbol(&out, "_edata").expect("_edata defined");
    assert!(
        buf >= 0x2000_0000 && counter >= 0x2000_0000,
        ".bss must follow the -Tdata address as in GNU ld (buf 0x20000000, counter 0x20000040); bald: buf {buf:#x}, counter {counter:#x}"
    );
    assert_ne!(edata, 0, "_edata must lie in the image (GNU ld: end of the read-only data), not 0");
}
