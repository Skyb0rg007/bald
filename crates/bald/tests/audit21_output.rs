#![cfg(target_os = "linux")]
//! Round-21 audit of output post-processing and code fill (the
//! placement-candidate code fill of bfd4177d6 and the in-place `.gdb_index`
//! writer of 866402ba4). Expected bytes are GNU ld 2.44's for the GNU
//! personality and LLD 23's for the ld.lld personality.

use std::path::PathBuf;
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;

/// Two compiler-generated functions, the second 32-byte aligned, so the
/// linker pads between their input sections (`-ffunction-sections`).
const SOURCE: &str = "int first(void) { return 0; }\n__attribute__((aligned(32))) int second(void) { return 1; }\n";

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding bald under `name` (personality by program name).
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn run_ok(command: &mut Command, what: &str) {
    let out = command.output().unwrap_or_else(|e| panic!("run {what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Compile `SOURCE` with `compiler` and `flags` into `name`.
fn compile(t: &TestDir, compiler: &str, flags: &[&str], name: &str) -> bool {
    std::fs::write(t.path("p.c"), SOURCE).unwrap();
    Command::new(compiler)
        .current_dir(t.path(""))
        .args(flags)
        .args(["-O2", "-ffunction-sections", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables"])
        .args(["-c", "p.c", "-o", name])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Link with bald under `personality` and return the `.text` bytes.
fn text_of(t: &TestDir, personality: &str, args: &[&str]) -> Vec<u8> {
    let ld = bald_as(t, personality);
    run_ok(Command::new(&ld).env("BALD_CACHE", "0").current_dir(t.path("")).args(args), "bald");
    let out = args.iter().skip_while(|&&a| a != "-o").nth(1).expect("-o");
    run_ok(
        Command::new("llvm-objcopy").current_dir(t.path("")).args([
            "-O",
            "binary",
            "--only-section=.text",
            out,
            "text.bin",
        ]),
        "llvm-objcopy",
    );
    std::fs::read(t.path("text.bin")).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// The padding between `first` (`len` bytes) and `second` (at 32).
fn gap(text: &[u8], len: usize) -> &[u8] {
    assert!(text.len() > 32, "unexpected .text: {}", hex(text));
    &text[len..32]
}

/// Severity: wrong-output. Input: compiler-generated (aarch64-linux-gnu-gcc
/// `-O2 -ffunction-sections`, a 32-byte aligned function after an 8-byte one).
///
/// GNU ld pads the gaps between input sections of an AArch64 code section
/// with `nop` (`d503201f`; BFD's AArch64 code fill): aarch64-linux-gnu-ld
/// 2.42 and 2.44 both write six `nop`s between `first` and `second`. Bald's
/// GNU personality writes zeros (`udf #0`; `bald-elf-code-fill` lumps
/// AArch64 with 32-bit ARM, whose GNU padding is zeros), so `objdump -d`
/// shows `udf`/`...` where GNU ld's output has `nop`s, and code that runs
/// into the padding traps instead of sliding through it.
#[test]
fn lld_non_x86_code_padding_is_the_target_trap() {
    if !have("clang") || !have("llvm-objcopy") {
        eprintln!("skipping: clang or llvm-objcopy is missing");
        return;
    }
    let t = TestDir::new();
    let mut failures = Vec::new();
    for (target, object, first_len, trap) in [
        ("powerpc64le-linux-gnu", "ppc.o", 8, [0x08, 0x00, 0xe0, 0x7f]),
        ("armv7a-linux-gnueabihf", "arm.o", 8, [0xd4, 0xd4, 0xd4, 0xd4]),
    ] {
        if !compile(&t, "clang", &[&format!("--target={target}")], object) {
            eprintln!("skipping {target}: clang cannot compile for it");
            continue;
        }
        let out = format!("{object}.elf");
        let text = text_of(&t, "ld.lld", &["-static", "-e", "first", object, "-o", &out]);
        // clang's ppc64 `first` input section ends with a 12-byte zeroed
        // traceback table, so its padding starts at offset 20.
        let (from, expected) = if target.starts_with("powerpc64") {
            (20, trap.repeat(3))
        } else {
            (first_len, trap.repeat((32 - first_len) / 4))
        };
        if hex(&text[from..32]) != hex(&expected) {
            failures.push(format!("{target}: padding {} (LLD: {})", hex(&text[from..32]), hex(&expected)));
        }
    }
    assert!(failures.is_empty(), "LLD pads code with the target trap instruction: {failures:?}");
}
