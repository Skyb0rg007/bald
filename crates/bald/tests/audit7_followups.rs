#![cfg(target_os = "linux")]
//! Round-7 audit: earlier rounds' unconfirmed suspicions, followed up with a
//! realistic input and a consumer that observes the difference.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{available, read_at_va, readelf};
use bald_test_support_lld::{Flavor, reference_lld_path};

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

/// The `(value, type, name)` of every `.symtab` entry of `file`.
fn symbols(file: &Path) -> Vec<(u64, String, String)> {
    let out = run_ok(Command::new(readelf()).args(["-sW"]).arg(file), "readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 || !fields[0].ends_with(':') {
                return None;
            }
            let value = u64::from_str_radix(fields[1], 16).ok()?;
            Some((value, fields[3].to_string(), fields[7].to_string()))
        })
        .collect()
}

/// A function symbol in flash (below the RAM origin) that names the thunk to
/// `target`, as GNU ld's `__<target>_veneer` and LLD's
/// `__Thumbv7ABSLongThunk_<target>` do.
fn thunk_symbol(file: &Path, target: &str) -> Option<String> {
    symbols(file)
        .into_iter()
        .find(|(value, kind, name)| kind == "FUNC" && *value < 0x2000_0000 && name != target && name.contains(target))
        .map(|(_, _, name)| name)
}

const RAMFUNC_SOURCE: &str = r#"
__attribute__((section(".ramfunc"), noinline)) int ram_copy(int x) { return x * 3 + 1; }
int main(void) { return ram_copy(4); }
"#;

/// An STM32-style script: code in flash, `.ramfunc` copied to SRAM.
const RAMFUNC_SCRIPT: &str = r#"
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 512K
         RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 128K }
ENTRY(main)
SECTIONS {
  .text : { *(.text*) } > FLASH
  .data : { *(.ramfunc*) *(.data*) } > RAM AT > FLASH
  .bss : { *(.bss*) } > RAM
}
"#;

/// Severity: wrong-output. Input: compiler-generated.
///
/// A Cortex-M firmware that runs a function from SRAM (`.ramfunc`, as
/// STM32/NXP SDKs do for flash programming routines) calls it from flash
/// 384 MiB away, beyond Thumb `bl`'s ±16 MiB, so the linker inserts a
/// long-branch thunk. GNU ld names it with a local `STT_FUNC` symbol
/// `__ram_copy_veneer`, LLD 23 with `__Thumbv7ABSLongThunk_ram_copy`. bald,
/// in both its GNU and ld.lld personalities, gives the thunk only mapping
/// symbols, so the thunk's bytes belong to no function. Consequence: LLDB
/// (attached to the program through a gdb stub) stepping into `ram_copy(4)`
/// stops with "step in failed (Could not create return address
/// breakpoint)" at an unnamed address with a one-frame backtrace; with GNU
/// ld's or LLD's output (or bald's once a `__ram_copy_veneer` symbol is
/// added with objcopy) the step completes. `objdump -d` also labels the
/// thunk `<main+0x6>`. Same in ARMv7-A code (bald's 16-byte Thumb/ARM
/// thunks). Found following up the round-6 note on unnamed ld.lld-mode
/// Thumb thunks.
#[test]
fn thumb_long_branch_thunk_has_a_function_symbol() {
    if !available("clang") {
        eprintln!("skipping: clang is not available");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("ramfunc.c");
    std::fs::write(&src, RAMFUNC_SOURCE).expect("write source");
    let obj = dir.path().join("ramfunc.o");
    run_ok(
        Command::new("clang")
            .args(["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4", "-O1", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "clang",
    );
    let script = dir.path().join("stm32.ld");
    std::fs::write(&script, RAMFUNC_SCRIPT).expect("write script");

    let reference = dir.path().join("lld.elf");
    let lld = reference_lld_path(Flavor::LdLld);
    run_ok(Command::new(&lld).arg("-T").arg(&script).arg(&obj).arg("-o").arg(&reference), "LLD");
    assert!(thunk_symbol(&reference, "ram_copy").is_some(), "premise: LLD names its thunk");

    let mut missing = Vec::new();
    for (personality, emulation) in [("ld", Some("armelf")), ("ld.lld", None)] {
        let out = dir.path().join(format!("{personality}.elf"));
        let mut command = Command::new(bald_as(dir.path(), personality));
        command.env("BALD_CACHE", "0");
        if let Some(emulation) = emulation {
            command.args(["-m", emulation]);
        }
        run_ok(command.arg("-T").arg(&script).arg(&obj).arg("-o").arg(&out), personality);
        if thunk_symbol(&out, "ram_copy").is_none() {
            missing.push(personality);
        }
    }
    assert!(missing.is_empty(), "no function symbol names the long-branch thunk to ram_copy (bald as {missing:?})");
}

fn thunk_records(file: &Path) -> Vec<(u64, u64)> {
    let output = run_ok(Command::new(readelf()).args(["-sW"]).arg(file), "readelf thunk records");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[3] != "FUNC" || fields[4] != "LOCAL" || !fields[7].contains("ram_copy") {
                return None;
            }
            let address = u64::from_str_radix(fields[1], 16).ok()?;
            (address < 0x2000_0000).then(|| (address, fields[2].parse().unwrap()))
        })
        .collect()
}

#[test]
fn arm_thunk_function_entries_and_synthetic_strip_policy() {
    if !available("clang") {
        eprintln!("skipping: clang is not available");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("ramfunc.c");
    let script = dir.path().join("stm32.ld");
    let keep = dir.path().join("keep.txt");
    let empty = dir.path().join("empty.txt");
    std::fs::write(&script, RAMFUNC_SCRIPT).unwrap();
    std::fs::write(&keep, "main\n").unwrap();
    std::fs::write(&empty, "").unwrap();
    let retain = format!("--retain-symbols-file={}", keep.display());
    let retain_empty = format!("--retain-symbols-file={}", empty.display());
    // GNU 2.44 and LLD 23 both retain linker-created FUNC records under
    // -x/-S and retain files, including empty files. Only -s removes them.
    for flags in [vec![], vec!["-x"], vec!["-S"], vec![retain.as_str()], vec![retain_empty.as_str()], vec!["-s"]] {
        let out = dir.path().join("reference.elf");
        std::fs::write(&src, RAMFUNC_SOURCE).unwrap();
        let obj = dir.path().join("reference.o");
        run_ok(
            Command::new("clang")
                .args(["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4", "-O1", "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&obj),
            "reference fixture",
        );
        run_ok(
            Command::new(reference_lld_path(Flavor::LdLld))
                .arg("-T")
                .arg(&script)
                .arg(&obj)
                .args(&flags)
                .arg("-o")
                .arg(&out),
            "reference strip policy",
        );
        assert_eq!(thunk_records(&out).is_empty(), flags.contains(&"-s"), "LLD policy: {flags:?}");
    }
    for (target, cpu, thumb_only, length, local) in [
        ("thumbv7em-none-eabi", "cortex-m4", true, 10, false),
        ("thumbv6m-none-eabi", "cortex-m0", true, 12, false),
        ("armv7a-none-eabi", "cortex-a8", false, 16, false),
        ("thumbv7a-none-eabi", "cortex-a8", false, 16, false),
        ("thumbv7em-none-eabi", "cortex-m4", true, 10, true),
    ] {
        let source = if local {
            "volatile int barrier;\nstatic __attribute__((section(\".ramfunc\"),noinline)) int ram_copy(int x) { return x * 3 + barrier; }\nint main(void) { return ram_copy(4); }\n"
        } else {
            RAMFUNC_SOURCE
        };
        std::fs::write(&src, source).unwrap();
        let obj = dir.path().join("input.o");
        run_ok(
            Command::new("clang")
                .args([&format!("--target={target}"), &format!("-mcpu={cpu}"), "-O1", "-c"])
                .arg(&src)
                .arg("-o")
                .arg(&obj),
            "compile thunk entry fixture",
        );
        for personality in ["ld", "ld.lld"] {
            for flags in [
                vec![],
                vec!["-x"],
                vec!["-S"],
                vec![retain.as_str()],
                vec![retain_empty.as_str()],
                vec!["-s"],
                vec!["--emit-relocs"],
            ] {
                let out = dir.path().join("bald.elf");
                run_ok(
                    Command::new(bald_as(dir.path(), personality))
                        .env("BALD_CACHE", "0")
                        .arg("-T")
                        .arg(&script)
                        .arg(&obj)
                        .args(&flags)
                        .arg("-o")
                        .arg(&out),
                    "link thunk entries",
                );
                let records = thunk_records(&out);
                if flags.contains(&"-s") {
                    assert!(records.is_empty(), "{target}/{personality}/{flags:?}: {records:?}");
                    continue;
                }
                let thumb = records
                    .iter()
                    .find(|(at, size)| at & 1 != 0 && *size == length)
                    .unwrap_or_else(|| panic!("{target}/{personality}/{flags:?}: no sized Thumb entry: {records:?}"));
                if !thumb_only {
                    assert!(records.contains(&((thumb.0 & !1) + 4, length - 4)), "ARM entry: {records:?}");
                    assert_eq!(read_at_va(&out, thumb.0 & !1, 4), [0x78, 0x47, 0xc0, 0x46]);
                }
                if flags.contains(&"--emit-relocs") {
                    let relocs = run_ok(Command::new(readelf()).arg("-rW").arg(&out), "retained relocations");
                    assert!(
                        String::from_utf8_lossy(&relocs.stdout).contains("ram_copy"),
                        "relocation symbol indices shifted"
                    );
                }
            }
        }
    }
}
