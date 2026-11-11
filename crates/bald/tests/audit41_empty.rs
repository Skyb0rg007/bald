#![cfg(target_os = "linux")]
//! Round-41 audit: empty and removed output sections in linker scripts
//! (GNU personality against GNU ld 2.44), found by a generator over
//! insertion points, section bodies, attributes, output kinds and arches.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Target {
    cc: &'static str,
    gnu_ld: &'static str,
    runner: &'static [&'static str],
}

const TARGETS: [Target; 3] = [
    Target { cc: "gcc", gnu_ld: "/opt/bald-test/binutils-2.44/bin/ld", runner: &[] },
    Target {
        cc: "aarch64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-aarch64-linux-gnu/bin/aarch64-linux-gnu-ld",
        runner: &["qemu-aarch64-static", "-L", "/usr/aarch64-linux-gnu"],
    },
    Target {
        cc: "riscv64-linux-gnu-gcc",
        gnu_ld: "/opt/bald-test/binutils-2.44-riscv64-linux-gnu/bin/riscv64-linux-gnu-ld",
        runner: &["qemu-riscv64-static", "-L", "/usr/riscv64-linux-gnu"],
    },
];

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A directory holding an `ld` symlink, for `gcc -B<dir>/`.
fn linker_dir(root: &Path, name: &str, program: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(program, dir.join("ld")).unwrap();
    dir
}

/// Links with `cc -B<ld_dir>/` and runs the program: `Err` holds the link error.
fn link_and_run(dir: &Path, target: &Target, ld_dir: &Path, args: &[&str], image: &str) -> Result<String, String> {
    let output = Command::new(target.cc)
        .current_dir(dir)
        .arg(format!("-B{}/", ld_dir.display()))
        .args(args)
        .args(["-o", image])
        .env("BALD_CACHE", "0")
        .output()
        .expect("spawn compiler driver");
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    let mut command = match target.runner.split_first() {
        Some((program, rest)) => {
            let mut command = Command::new(program);
            command.args(rest);
            command
        }
        None => Command::new(dir.join(image)),
    };
    if !target.runner.is_empty() {
        command.arg(dir.join(image));
    }
    let run = command.current_dir(dir).output().expect("run program");
    Ok(format!("rc={:?} {}", run.status.code(), String::from_utf8_lossy(&run.stdout)))
}

/// Runs `check` for every available target with (reference, bald) results.
fn each_target(
    files: &[(&str, &str)],
    args: &[&str],
    mut check: impl FnMut(&str, Option<Result<String, String>>, Result<String, String>),
) {
    let mut ran = false;
    for target in &TARGETS {
        if !have(target.cc) || target.runner.first().is_some_and(|runner| !have(runner)) {
            eprintln!("skipping {}: toolchain or qemu missing", target.cc);
            continue;
        }
        ran = true;
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let bald = linker_dir(dir, "bald", &bald_executable());
        let reference = Path::new(target.gnu_ld)
            .exists()
            .then(|| link_and_run(dir, target, &linker_dir(dir, "gnu", Path::new(target.gnu_ld)), args, "gnu.out"));
        check(target.cc, reference, link_and_run(dir, target, &bald, args, "bald.out"));
    }
    if !ran {
        eprintln!("skipping: no toolchain");
    }
}

/// Severity: rejection. Input: real-script (a project `INSERT AFTER
/// .init_array` fragment for an optional, cache-line aligned hook table)
/// with compiler-generated C; found by the round-41 empty-section generator.
/// Rule: GNU ld 2.44 links
/// `SECTIONS { .hooks : { . = ALIGN(64); __hooks_start = .; KEEP(*(.hooks)) __hooks_end = .; } } INSERT AFTER .init_array;`
/// into a PIE when no object contributes a `.hooks` entry (the feature is
/// configured out): the section stays as an empty RELRO section and the
/// program prints `hooks=0` (x86-64, AArch64, RISC-V 64; also `-z now`,
/// `-static`, `-static-pie`, and `INSERT BEFORE .got` / `BEFORE .dynamic`
/// / `AFTER .data.rel.ro`). bald refuses every one of them with "INSERT
/// addresses and program headers do not settle" (AArch64/RISC-V `AFTER
/// .data.rel.ro`: "the script's symbols do not settle"). With one `.hooks`
/// entry, with `-no-pie` or `-z norelro`, and with the fragment outside
/// RELRO (`AFTER .data`) bald links. Distinct from the open
/// audit38_script::gnu_relro_insert_with_an_align_after_its_inputs_settles
/// (there the `ALIGN` follows the inputs and the table is non-empty; a
/// leading `ALIGN` with data links) and from
/// audit40_gnures::gnu_static_empty_insert_section_with_an_align_after_rodata_settles
/// (outside RELRO, trailing `ALIGN`).
/// Consequence: any program whose optional table is empty cannot be linked.
/// Likely crate: backwards RELRO packing of an empty INSERT description
/// whose only size comes from its leading `ALIGN`
/// (`crates/bald-layout-assign-addresses/src/insert.rs`,
/// `crates/bald-layout-insert-contract/src/lib.rs` `packing_alignment`).
#[test]
fn gnu_empty_relro_insert_section_with_a_leading_align_links() {
    let main = "#include <stdio.h>\ntypedef void (*hook)(void);\nextern hook __hooks_start[], __hooks_end[];\n\
        int main(void) {\n  int n = 0;\n  for (hook *p = __hooks_start; p < __hooks_end; p++) { (*p)(); n++; }\n\
        \x20 printf(\"hooks=%d\\n\", n);\n  return 0;\n}\n";
    let script = "SECTIONS { .hooks : { . = ALIGN(64); __hooks_start = .; KEEP(*(.hooks)) __hooks_end = .; } } \
        INSERT AFTER .init_array;\n";
    let mut failures = Vec::new();
    each_target(&[("e.c", main), ("hooks.ld", script)], &["-pie", "e.c", "-Wl,-T,hooks.ld"], |cc, reference, bald| {
        if let Some(reference) = reference {
            assert_eq!(reference.as_deref(), Ok("rc=Some(0) hooks=0\n"), "{cc}: GNU ld 2.44");
        }
        if bald.as_deref() != Ok("rc=Some(0) hooks=0\n") {
            failures.push(format!("{cc}: GNU ld 2.44 links and prints hooks=0; bald: {bald:?}"));
        }
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: runtime. Input: real-script (an `INSERT AFTER .data` fragment
/// that sorts a `__start_`/`__stop_` hook set by priority,
/// `hooks : { KEEP(*(SORT(hooks.*))) }`) with compiler-generated C whose
/// default-priority entries use the plain `hooks` section name.
/// Rule: GNU ld 2.44 places an orphan input section into the script's
/// output section of the same name (`ldlang` finds the existing output
/// statement before any orphan placement), so the plain `hooks` entry joins
/// the sorted `hooks` output section after `hooks.1` and `hooks.2`, the
/// `__start_hooks`..`__stop_hooks` bounds cover all three, and the program
/// prints `h1 h2 h0` (x86-64, AArch64, RISC-V 64; `-pie` and `-static`).
/// With the same section in a full `-T` script bald merges it too; LLD 23
/// also merges it. Under `INSERT` bald's GNU personality creates a second
/// output section also named `hooks` for the orphan and binds the
/// `__start_`/`__stop_` bounds to that one: the program prints only `h0`.
/// (The ld.lld personality merges the non-empty case; when the script's own
/// patterns match nothing it also puts the orphan elsewhere.)
/// Consequence: hooks registered under explicit priorities silently never
/// run; the image has two sections named `hooks`.
/// Likely crate: GNU orphan placement against `INSERT`ed output
/// descriptions (`crates/bald-layout-script-orphans`).
#[test]
fn gnu_orphan_joins_the_insert_section_of_its_own_name() {
    let source = "#include <stdio.h>\ntypedef void (*hook)(void);\n\
        static void h0(void) { puts(\"h0\"); }\nstatic void h1(void) { puts(\"h1\"); }\n\
        static void h2(void) { puts(\"h2\"); }\n\
        __attribute__((section(\"hooks.1\"), used)) static hook a1 = h1;\n\
        __attribute__((section(\"hooks.2\"), used)) static hook a2 = h2;\n\
        __attribute__((section(\"hooks\"), used)) static hook a0 = h0;\n\
        extern hook __start_hooks[], __stop_hooks[];\n\
        int main(void) { for (hook *p = __start_hooks; p < __stop_hooks; p++) (*p)(); return 0; }\n";
    let script = "SECTIONS { hooks : { KEEP(*(SORT(hooks.*))) } } INSERT AFTER .data;\n";
    let mut failures = Vec::new();
    each_target(&[("p.c", source), ("p.ld", script)], &["-pie", "p.c", "-Wl,-T,p.ld"], |cc, reference, bald| {
        let expected = "rc=Some(0) h1\nh2\nh0\n";
        if let Some(reference) = reference {
            assert_eq!(reference.as_deref(), Ok(expected), "{cc}: GNU ld 2.44");
        }
        if bald.as_deref() != Ok(expected) {
            failures.push(format!("{cc}: GNU ld 2.44 runs h1 h2 h0; bald: {bald:?}"));
        }
    });
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: rejection. Input: compiler-generated (a zero-length
/// `__thread` marker array in its own section, collected by an
/// `INSERT AFTER .data` script, the TLS form of the zero-length marker
/// arrays projects use for tables).
/// Rule: GNU ld 2.44 removes an output section that ends up empty (no
/// bytes, no `KEEP`, no assignment) before mapping sections to segments,
/// whatever its input flags: with
/// `SECTIONS { .tls_hooks : { *(.tls_hooks) } } INSERT AFTER .data;` and
/// only `__thread char tls_hooks_start[0]` in `.tls_hooks` (flags `WAT`),
/// it links on x86-64, AArch64 and RISC-V 64 (`-pie`, `-no-pie`,
/// `-static`) and the program prints `3 1`; the same holds with the
/// section in a full `-T` copy of the built-in script. bald keeps the empty
/// TLS section for its TLS adjacency check and refuses the link: "TLS
/// sections are not adjacent: non-TLS section .init_array lies between
/// them" (`.preinit_array` on RISC-V). With `KEEP` both linkers refuse;
/// with `--gc-sections` removing a non-empty TLS input bald links. Distinct
/// from the open audit40_arch::gnu_insert_of_an_empty_writable_section_does_not_make_code_writable
/// (segment flags, `INSERT` only; this fails for full scripts too).
/// Likely crate: the PT_TLS contiguity check over output sections that
/// GNU would remove (`crates/bald-layout-segments`).
#[test]
fn gnu_empty_tls_script_section_is_removed_before_the_tls_adjacency_check() {
    let source = "#include <stdio.h>\n\
        __attribute__((section(\".tls_hooks\"), used)) __thread char tls_hooks_start[0];\n\
        __thread int tv = 3;\nint counter = 1;\n\
        int main(void) { printf(\"%d %d\\n\", tv, counter); return 0; }\n";
    let script = "SECTIONS { .tls_hooks : { *(.tls_hooks) } } INSERT AFTER .data;\n";
    let mut failures = Vec::new();
    each_target(&[("t.c", source), ("t.ld", script)], &["-pie", "t.c", "-Wl,-T,t.ld"], |cc, reference, bald| {
        let expected = "rc=Some(0) 3 1\n";
        if let Some(reference) = reference {
            assert_eq!(reference.as_deref(), Ok(expected), "{cc}: GNU ld 2.44");
        }
        if bald.as_deref() != Ok(expected) {
            failures.push(format!("{cc}: GNU ld 2.44 links and prints `3 1`; bald: {bald:?}"));
        }
    });
    assert!(failures.is_empty(), "{failures:#?}");
}
