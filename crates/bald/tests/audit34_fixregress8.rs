#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-34 audit (round 11, strict criteria) of the fixes landed after
//! FIXREGRESS7 (`0911b0fb0d`, `942812e555`, `7541a69b0b`): neighbouring
//! inputs of each repaired rule, linked and run.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-fixregress8-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld` symlink to bald, for `gcc -B`.
fn driver_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn run_ok(dir: &Path, program: &str, args: &[&str]) -> String {
    let out = Command::new(program).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `(exit code, stdout)` of a program in `dir`; `None` on a signal.
fn run_program(dir: &Path, name: &str) -> (Option<i32>, String) {
    let out = Command::new(dir.join(name)).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The value of `.symtab` symbol `name` in `image`.
fn symbol(dir: &Path, image: &str, name: &str) -> Option<u64> {
    let nm = run_ok(dir, "nm", &[image]);
    nm.lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() == 3 && fields[2] == name).then(|| u64::from_str_radix(fields[0], 16).unwrap())
    })
}

/// Severity: wrong-output (run time: `_end`/`end` lie a page past the end
/// of `.bss`; a program that walks its data up to `_end` faults).
///
/// Category A. Reference: GNU ld 2.42 (`/usr/bin/ld`). An output section
/// that is removed because it is empty does not move `.` for the top-level
/// assignments that follow it, even when it has an address expression and
/// the next removed section's body holds only `. = ALIGN(. != 0 ? 8 : 1);`.
/// GNU's own x86-64 default script ends with exactly that pair
/// (`.lrodata ALIGN(MAXPAGESIZE) + (. & (MAXPAGESIZE - 1))` with no
/// contents, then `.ldata` with the same address and that `ALIGN`), so
/// `_end = .;` is the end of `.bss`.
///
/// Repro (minimal): `SECTIONS { . = 0x4000; .data : { *(.data) } .bss : {
/// *(.bss) } .lrodata ALIGN(0x1000) + (. & 0xfff) : { *(.lrodata) } .ldata
/// ALIGN(0x1000) + (. & 0xfff) : { *(.ldata) . = ALIGN(. != 0 ? 8 : 1); }
/// _end = .; }` with 8 bytes of `.data` and 12 of `.bss`: GNU ld 2.42 gives
/// `_end` 0x4014, bald 0x5014 (the removed `.lrodata`'s address; the next
/// real section is placed correctly — only the top-level assignments read
/// the wrong `.`). The same walker state gives the opposite error after a
/// removed addressed section followed by one with a symbol assignment
/// (`.a 0x9000 : { *(.a) } .b 0xa000 : { *(.b) y = 1; } _end = .;`: GNU
/// 0xa000, bald 0x4014, the stale first section's start). Real-world repro:
/// `gcc -no-pie` (or `-pie`, or `-shared`) with `-Wl,-T,` GNU's own
/// `ld --verbose` script; a program summing the bytes from `__bss_start` to
/// `_end` runs under GNU ld and dies with SIGSEGV under bald.
///
/// Offending code: `crates/bald-layout-script-walk/src/walker.rs`
/// `handle_command` (removed-output branch: `absent_dot` /
/// `ignored_dot` / `section_resume` bookkeeping across consecutive removed
/// sections) and `handle_event` (`ignored_dot` replay for assignments).
/// Pre-existing as far as code reading shows (7541a69b0b's new
/// `resumes_next` branch needs an output `ALIGN(n)`, absent here); found
/// probing that commit's removed-empty-section neighbours.
#[test]
fn gnu_end_after_removed_large_data_sections_of_the_default_script() {
    if !have("gcc") || !have("ld") || !have("nm") {
        eprintln!("skipping: gcc, ld or nm not available");
        return;
    }
    let dir = scratch("01");

    // Minimal script: the `_end` value.
    std::fs::write(dir.join("t.s"), ".data\n.quad 1\n.bss\n.zero 12\n").unwrap();
    run_ok(&dir, "as", &["t.s", "-o", "t.o"]);
    std::fs::write(
        dir.join("t.ld"),
        "SECTIONS { . = 0x4000; .data : { *(.data) } .bss : { *(.bss) }\n\
         .lrodata ALIGN(0x1000) + (. & 0xfff) : { *(.lrodata) }\n\
         .ldata ALIGN(0x1000) + (. & 0xfff) : { *(.ldata) . = ALIGN(. != 0 ? 8 : 1); }\n\
         _end = .; }\n",
    )
    .unwrap();
    run_ok(&dir, "ld", &["-e", "0", "-T", "t.ld", "t.o", "-o", "t.gnu"]);
    let bald = Command::new(bald_executable())
        .current_dir(&dir)
        .env("BALD_CACHE", "0")
        .args(["-e", "0", "-T", "t.ld", "t.o", "-o", "t.bald"])
        .output()
        .unwrap();
    assert!(bald.status.success(), "bald: {}", String::from_utf8_lossy(&bald.stderr));
    let gnu_end = symbol(&dir, "t.gnu", "_end");
    let bald_end = symbol(&dir, "t.bald", "_end");

    // The default script, run.
    std::fs::write(
        dir.join("q.c"),
        "#include <stdio.h>\nextern char __bss_start[], _end[];\nint z[3];\n\
         int main(void){ unsigned s = 0; for (char *p = __bss_start; p < _end; p++) s += *p;\n\
         printf(\"%ld %u\\n\", (long)(_end - __bss_start), s); return 0; }\n",
    )
    .unwrap();
    run_ok(&dir, "gcc", &["-O1", "-c", "q.c", "-o", "q.o"]);
    let verbose = run_ok(&dir, "ld", &["--verbose"]);
    let script: Vec<&str> = verbose.split("==================================================").collect();
    assert!(script.len() >= 3 && script[1].contains(".ldata"), "GNU ld --verbose prints its default script");
    std::fs::write(dir.join("default.ld"), script[1]).unwrap();
    run_ok(&dir, "gcc", &["-no-pie", "q.o", "-Wl,-T,default.ld", "-o", "q.gnu"]);
    let bin = format!("-B{}/", driver_dir(&dir).display());
    run_ok(&dir, "gcc", &[&bin, "-no-pie", "q.o", "-Wl,-T,default.ld", "-o", "q.bald"]);
    let gnu = run_program(&dir, "q.gnu");
    assert_eq!(gnu.0, Some(0), "GNU ld's program runs: {gnu:?}");
    let bald_run = run_program(&dir, "q.bald");

    assert_eq!(
        (bald_end, bald_run),
        (gnu_end, gnu),
        "`_end` after the removed `.lrodata`/`.ldata` pair must be where GNU ld 2.42 puts it (0x4014 in the \
         minimal script), and the program walking `__bss_start`..`_end` must run as GNU ld's does"
    );
}

/// A run of removed descriptions has separate sizing and live counters.
/// Named body assignments instantiate the new address; default-script dot
/// markers do not. A following top-level assignment commits the sizing dot
/// for the next real output. Compare the whole sequence with GNU directly.
#[test]
fn gnu_consecutive_removed_outputs_keep_live_and_sizing_counters_distinct() {
    if !have("as") || !have("ld") || !have("nm") {
        eprintln!("skipping: as, ld or nm unavailable");
        return;
    }
    let dir = scratch("removed-counter-runs");
    std::fs::write(dir.join("input.s"), ".data\n.quad 1\n.bss\n.zero 12\n").unwrap();
    run_ok(&dir, "as", &["input.s", "-o", "input.o"]);
    for (body_index, body) in
        ["*(.b)", "*(.b) . = ALIGN(. != 0 ? 8 : 1);", "*(.b) y = 1;", "*(.b) PROVIDE(y = 1);", "*(.b) y = .;"]
            .into_iter()
            .enumerate()
    {
        for assignment in [false, true] {
            let observed = if assignment { "seen = .;" } else { "" };
            let script = format!(
                "SECTIONS {{ . = 0x4000; .data : {{ *(.data) }} .bss : {{ *(.bss) }} \
                 .a 0x9000 : {{ *(.a) }} .b 0xa000 : {{ {body} }} \
                 {observed} .probe : {{ LONG(1) }} tail = .; }}"
            );
            std::fs::write(dir.join("script.ld"), script).unwrap();
            run_ok(&dir, "ld", &["-e", "0", "-T", "script.ld", "input.o", "-o", "reference"]);
            let output = Command::new(bald_executable())
                .current_dir(&dir)
                .env("BALD_CACHE", "0")
                .args(["-e", "0", "-T", "script.ld", "input.o", "-o", "candidate"])
                .output()
                .unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            for name in ["seen", "tail"] {
                assert_eq!(
                    symbol(&dir, "candidate", name),
                    symbol(&dir, "reference", name),
                    "body {body_index}, intervening assignment {assignment}, symbol {name}"
                );
            }
        }
    }
}
