#![cfg(target_os = "linux")]
//! Round-4 audit findings from realistic C/C++ programs cross-compiled for
//! 32-bit ARM, ppc64le, s390x, aarch64 and riscv64 glibc targets, linked by
//! bald's GNU and ld.lld personalities and compared with GNU ld and LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// `clang --target=<triple> -c` of `source`, written as `name` in `dir`.
fn clang_object(dir: &Path, triple: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(
        Command::new("clang").arg(format!("--target={triple}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang",
    );
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run bald")
}

/// Severity: crash. Input: compiler-generated.
///
/// Libraries a link adds after its command-line inputs (an ELF object's
/// `.deplibs`, from `#pragma comment(lib, "bar")`, and the libraries GCC's
/// LTO plugin passes through after the LTO objects) are ranked after every
/// preceding unit (`bald_input_rank::rank_after`). On ppc64 the preceding
/// units include the synthetic `-Os` save/restore archive member
/// (`bald-ppc64-save-restore`), whose rank is `u32::MAX - 1`, so
/// `scan_ranks` adds `RANK_STEP` past `u32::MAX` and bald panics ("attempt
/// to add with overflow" at `bald-input-rank/src/lib.rs`). LLD 23 links the
/// library. The same overflow aborts every GNU-mode `powerpc64le-linux-gnu-gcc
/// -flto` link, where the plugin passes `-lgcc -lgcc_s -lc` through (found
/// building an LTO shared library for ppc64le); other targets are fine.
#[test]
fn ppc64_libraries_added_after_inputs_do_not_overflow_the_scan_rank() {
    if !tools(&["clang", "llvm-ar", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let triple = "powerpc64le-linux-gnu";
    let user = clang_object(
        dir.path(),
        triple,
        "user.c",
        "#pragma comment(lib, \"bar\")\nint bar(void);\nint use_bar(void) { return bar() + 1; }\n",
        &["-O2", "-fPIC"],
    );
    let bar = clang_object(dir.path(), triple, "bar.c", "int bar(void) { return 41; }\n", &["-O2", "-fPIC"]);
    run_ok(Command::new("llvm-ar").arg("rc").arg(dir.path().join("libbar.a")).arg(&bar), "llvm-ar");
    let out = bald(
        dir.path(),
        "ld.lld",
        &["-shared", "-L", dir.path().to_str().unwrap(), user.to_str().unwrap(), "-o", "user.so"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && !stderr.contains("panicked"), "LLD 23 links this; bald: {stderr}");
    let symbols =
        run_ok(Command::new("llvm-readelf").arg("--dyn-syms").arg(dir.path().join("user.so")), "llvm-readelf");
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(
        symbols.lines().any(|line| line.ends_with(" bar") && !line.contains(" UND ")),
        "the .deplibs archive member defining `bar` should be linked in:\n{symbols}"
    );
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld merges 32-bit ARM build attributes tag by tag
/// (`elf32_arm_merge_eabi_attributes`): `Tag_ABI_HardFP_use` follows
/// `Tag_FP_arch`, and two inputs with an FP architecture but different
/// `Tag_ABI_HardFP_use` values merge to 0 (implied by `Tag_FP_arch`), while
/// `Tag_ABI_optimization_goals` and `Tag_ABI_FP_optimization_goals` keep the
/// first input's value. bald's GNU personality merges both by taking the
/// largest value, as for an unknown integer tag. Every armhf glibc link hits
/// this: `Scrt1.o` (first) has neither tag, `crti.o`/`crtn.o` declare
/// `Tag_ABI_HardFP_use: Deprecated` (3) and gcc's `crtbeginS.o` and user code
/// declare `Tag_ABI_optimization_goals: Aggressive Speed`. GNU ld's output has
/// neither tag; bald's `.ARM.attributes` claims both (seen with `readelf -A`
/// on every arm-linux-gnueabihf-gcc program linked by bald).
#[test]
fn arm_gnu_attribute_merge_keeps_hardfp_use_and_optimization_goals_as_gnu_ld() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let triple = "armv7a-linux-gnueabihf";
    let head = ".syntax unified\n.arch armv7-a\n.fpu vfpv3-d16\n.eabi_attribute 28, 1\n";
    let first =
        clang_object(dir.path(), triple, "first.s", &format!("{head}.text\n.global _start\n_start:\n bx lr\n"), &[]);
    let second = clang_object(
        dir.path(),
        triple,
        "second.s",
        &format!("{head}.eabi_attribute 27, 3\n.eabi_attribute 30, 2\n.text\n.global f\nf:\n bx lr\n"),
        &[],
    );
    let out = bald(
        dir.path(),
        "ld",
        &["-m", "armelf_linux_eabi", first.to_str().unwrap(), second.to_str().unwrap(), "-o", "out"],
    );
    assert!(out.status.success(), "bald failed: {}", String::from_utf8_lossy(&out.stderr));
    let attrs = run_ok(Command::new("llvm-readelf").arg("-A").arg(dir.path().join("out")), "llvm-readelf -A");
    let attrs = String::from_utf8_lossy(&attrs.stdout);
    for tag in ["ABI_HardFP_use", "ABI_optimization_goals"] {
        assert!(
            !attrs.lines().any(|line| line.trim() == format!("TagName: {tag}")),
            "GNU ld's merged attributes have no {tag}:\n{attrs}"
        );
    }
}
