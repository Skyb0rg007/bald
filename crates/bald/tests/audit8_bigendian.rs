#![cfg(target_os = "linux")]
//! Round-8 audit findings for the big-endian forms of bald's little-endian
//! targets (aarch64_be, armeb BE8) and for m68k, compared with LLD 23,
//! aarch64-linux-gnu-ld 2.44 and the psABIs, with freestanding programs run
//! under qemu.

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

fn run(command: &mut Command) -> Output {
    command.output().expect("spawn a tool")
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = run(command);
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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

fn clang(dir: &Path, target: &str, flags: &[&str], name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).expect("write source");
    let obj = dir.join(format!("{name}.o"));
    run_ok(
        Command::new("clang").arg(format!("--target={target}")).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj),
        "clang",
    );
    obj
}

/// Severity: crash. Input: compiler-generated.
///
/// A relocatable link (`ld -r`, used by kernel-module, firmware and
/// incremental builds) of aarch64_be objects built with
/// `-mbranch-protection=bti` (or `=standard`, the default of hardened
/// toolchains) must keep their merged `.note.gnu.property` (BTI/PAC/GCS)
/// in the output, written big-endian, as LLD 23 and GNU ld 2.44
/// (`aarch64-linux-gnu-ld -EB -r`) do. bald merges the property for the
/// `-r` output but its big-endian table swap asserts that no big-endian
/// target has program properties
/// (`bald-output-rel/src/lib.rs`, `swap_tables`:
/// `debug_assert!(bin.metadata.gnu_property.is_none())`), so both the
/// ld.lld and the GNU personality panic on every such `-r` link in a build
/// with debug assertions (the property writer in
/// `bald-output-rel-metadata` already encodes big-endian, so the assertion
/// is stale rather than the encoding wrong). The same objects link to
/// executables and shared libraries fine.
#[test]
fn aarch64_be_relocatable_link_keeps_the_gnu_property_note() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let dir = dir.path();
    let obj = clang(
        dir,
        "aarch64_be-linux-gnu",
        &["-O2", "-mbranch-protection=bti"],
        "f",
        "int f(int x) { return x + 1; }\nint g(int (*p)(int)) { return p(2); }\n",
    );
    let notes = run_ok(Command::new("llvm-readelf").arg("-n").arg(&obj), "llvm-readelf");
    if !String::from_utf8_lossy(&notes.stdout).contains("aarch64 feature: BTI") {
        eprintln!("skipping: clang emitted no BTI property note");
        return;
    }
    for personality in ["ld.lld", "ld"] {
        let out = dir.join(format!("r-{personality}.o"));
        let mut command = Command::new(bald_as(dir, personality));
        command.env("BALD_CACHE", "0").current_dir(dir);
        if personality == "ld" {
            command.arg("-EB");
        }
        let result = run(command.arg("-r").arg(&obj).arg("-o").arg(&out));
        assert!(
            result.status.success(),
            "bald ({personality}) -r of a BTI aarch64_be object failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let notes = run_ok(Command::new("llvm-readelf").arg("-n").arg(&out), "llvm-readelf");
        let notes = String::from_utf8_lossy(&notes.stdout);
        assert!(
            notes.contains("NT_GNU_PROPERTY_TYPE_0") && notes.contains("aarch64 feature: BTI"),
            "bald ({personality}) -r output lost the big-endian BTI property:\n{notes}"
        );
    }
}
