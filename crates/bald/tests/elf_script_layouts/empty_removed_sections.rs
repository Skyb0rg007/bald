#![cfg(target_os = "linux")]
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

/// GNU ld 2.44 links `SECTIONS { .hooks : { . = ALIGN(64); __hooks_start = .;
/// KEEP(*(.hooks)) __hooks_end = .; } } INSERT AFTER .init_array;` into a PIE
/// when no object contributes a `.hooks` entry (the feature is configured out):
/// the section stays as an empty RELRO section and the program prints `hooks=0`
/// (x86-64, AArch64, RISC-V 64; also `-z now`, `-static`, `-static-pie`, and
/// `INSERT BEFORE .got` / `BEFORE .dynamic` / `AFTER .data.rel.ro`).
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

/// GNU ld 2.44 places an orphan input section into the script's output section
/// of the same name (`ldlang` finds the existing output statement before any
/// orphan placement), so the plain `hooks` entry joins the sorted `hooks`
/// output section after `hooks.1` and `hooks.2`, the
/// `__start_hooks`..`__stop_hooks` bounds cover all three, and the program
/// prints `h1 h2 h0` (x86-64, AArch64, RISC-V 64; `-pie` and `-static`). With
/// the same section in a full `-T` script bald merges it too; LLD 23 also
/// merges it. (The ld.lld personality merges the non-empty case; when the
/// script's own patterns match nothing it also puts the orphan elsewhere.)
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

/// GNU ld 2.44 removes an output section that ends up empty (no bytes, no
/// `KEEP`, no assignment) before mapping sections to segments, whatever its
/// input flags: with `SECTIONS { .tls_hooks : { *(.tls_hooks) } } INSERT AFTER
/// .data;` and only `__thread char tls_hooks_start[0]` in `.tls_hooks` (flags
/// `WAT`), it links on x86-64, AArch64 and RISC-V 64 (`-pie`, `-no-pie`,
/// `-static`) and the program prints `3 1`; the same holds with the section in
/// a full `-T` copy of the built-in script.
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
