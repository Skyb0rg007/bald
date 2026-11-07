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

/// Severity: wrong-output. Input: compiler-generated (`clang
/// --target=powerpc64le-linux-gnu` and `--target=armv7a-linux-gnueabihf`,
/// `-O2 -ffunction-sections`, a 32-byte aligned function after another).
///
/// LLD fills the gaps between input sections of an executable output
/// section with the target's trap instruction (`TargetInfo::trapInstr`):
/// `tw 31,0,0` (`7fe00008`) on ppc64, `d4d4d4d4` on ARM (and `break 0` on
/// LoongArch, `07 07` on s390x). Bald's ld.lld personality uses trap fill
/// only for x86 and otherwise writes GNU's padding: ppc64 `nop`s
/// (`60000000`) and ARM zeros (`andeq r0, r0, r0`, which executes as a
/// no-op). Code that runs into the padding keeps going instead of trapping
/// at once, and the bytes differ from LLD 23's output.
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

/// LLD fills an input gap before script data overwrites part of it. The
/// surviving trap bytes retain the original gap's phase on reused outputs too.
#[test]
fn lld_code_padding_keeps_phase_under_script_data_and_output_reuse() {
    if !have("clang") || !have("llvm-objcopy") || !have("llvm-nm") {
        eprintln!("skipping: clang, llvm-objcopy or llvm-nm is missing");
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("phase.s"), ".section .text.a,\"ax\"\n.globl first\nfirst:\n.byte 0xa1,0xa1,0xa1,0xa1,0xa1\n.section .text.b,\"ax\"\n.p2align 5\n.globl second\nsecond:\n.byte 0xb1\n").unwrap();
    run_ok(
        Command::new("clang")
            .args(["--target=powerpc-linux-gnu", "-c"])
            .arg(t.path("phase.s"))
            .arg("-o")
            .arg(t.path("phase.o")),
        "compile real PPC32 gap fixture",
    );
    for (script, overlay) in [
        ("SECTIONS { .text : { *(.text.a) marker = .; BYTE(0x77); . = ALIGN(32); *(.text.b) } }", &[0x77][..]),
        (
            "SECTIONS { .text : { *(.text.a) marker = .; BYTE(0x77); SHORT(0x6655); . = ALIGN(32); *(.text.b) } }",
            &[0x77, 0x66, 0x55][..],
        ),
    ] {
        std::fs::write(t.path("phase.ld"), script).unwrap();
        for incremental in [false, true] {
            for threads in ["--threads=1", "--threads=4"] {
                let mut args = vec![
                    "--no-fork",
                    threads,
                    "-static",
                    "-e",
                    "first",
                    "-T",
                    "phase.ld",
                    "phase.o",
                    "-o",
                    "phase.elf",
                ];
                if incremental {
                    args.push("--incremental");
                }
                for _ in 0..3 {
                    let text = text_of(&t, "ld.lld", &args);
                    let table =
                        Command::new("llvm-nm").arg("--numeric-sort").arg(t.path("phase.elf")).output().unwrap();
                    assert!(table.status.success(), "{}", String::from_utf8_lossy(&table.stderr));
                    let table = String::from_utf8(table.stdout).unwrap();
                    let symbol = |name: &str| {
                        let row = table.lines().find(|row| row.split_whitespace().last() == Some(name)).unwrap();
                        usize::from_str_radix(row.split_whitespace().next().unwrap(), 16).unwrap()
                    };
                    let first = symbol("first");
                    let marker = symbol("marker") - first;
                    let second = symbol("second") - first;
                    // --incremental reserves a 64-byte first input slot.
                    // LLD has no equivalent mode; qualify its geometry and
                    // fresh/reused consistency separately from LLD parity.
                    assert_eq!((marker, second), if incremental { (64, 96) } else { (5, 32) });
                    assert_eq!(&text[..5], &[0xa1; 5]);
                    assert_eq!(&text[marker..marker + overlay.len()], overlay);
                    assert_eq!(text[second], 0xb1);
                    let mut expected = vec![0xa1u8; 5];
                    expected.extend([0x7f, 0xe0, 0x00, 0x08].into_iter().cycle().take(second - 5));
                    expected[marker..marker + overlay.len()].copy_from_slice(overlay);
                    expected.push(0xb1);
                    assert_eq!(
                        &text[..expected.len()],
                        expected,
                        "script={script} incremental={incremental} {threads}"
                    );
                }
            }
        }
    }
}
