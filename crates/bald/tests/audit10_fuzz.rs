#![cfg(target_os = "linux")]
//! Round-10 differential testing with generated multi-file C/C++ programs on
//! the non-x86 targets (ARM/Thumb with `-mlong-calls`, ppc64le
//! power8/9/10 with every code model, s390x, RISC-V with and without
//! compression/relaxation, AArch64 tiny/small/large and branch protection,
//! i386): shared libraries with version scripts and `-Bsymbolic`,
//! interposition, copy relocations, all TLS models, IFUNCs, dlopen plugins,
//! C++ exceptions and RTTI across DSOs, `ld -r` partial links, padding that
//! forces range-extension thunks, RELR, gc-sections and LTO, under the GNU
//! and ld.lld personalities. Each test is a reduction of a generated
//! program whose link diverged from GNU ld or LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn output(command: &mut Command) -> Output {
    command.env("BALD_CACHE", "0").output().expect("spawn")
}

fn ok(command: &mut Command, what: &str) -> String {
    let out = output(command);
    assert!(
        out.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn compile(compiler: &str, flags: &[&str], source: &Path, object: &Path) {
    ok(
        Command::new(compiler).args(flags).arg("-c").arg(source).arg("-o").arg(object),
        &format!("{compiler} {}", source.display()),
    );
}

/// Severity: rejection. Input: compiler-generated (reduced from a generated
/// program whose executable modules were first combined with `ld -r`, as
/// kernel `vmlinux.o`/partial-link builds do, giving one 35 MiB `.text`).
///
/// A ppc64le object whose single `.text` input section is larger than the
/// ±32 MiB `bl` range (`before` at its start calls `after` at its end, with
/// a big function between them: one large generated translation unit, or
/// the `.text` of an `ld -r` partial link of objects built without
/// `-ffunction-sections`) links with LLD 23 (a long-branch stub placed
/// before the input section) and with GNU ld (a stub group). bald refuses
/// it in both personalities: "ppc64 branch at … is out of range and no
/// thunk boundary is reachable — an input section exceeds the
/// 33554432-byte branch range". F1717 let the veneer planner fall back to a
/// thunk position before the call, but only for ARM (`layout.arm.and_then`
/// in `bald-layout-veneer`); ppc64 still only looks forward of the call, so
/// any such program or partial-link result cannot be linked. AArch64 has
/// the same gap (a 135 MB `.text` with the same shape is refused "aarch64
/// branch … no thunk boundary is reachable" while LLD 23 links it).
#[test]
fn ppc64_call_across_input_section_larger_than_branch_range_links() {
    let gcc = "powerpc64le-linux-gnu-gcc";
    if !have(gcc) {
        eprintln!("skipping: {gcc} not installed");
        return;
    }
    let t = TestDir::new();
    let source = write(
        &t,
        "big.c",
        "__attribute__((noinline)) int after(int x);\n\
         __attribute__((noinline)) int before(int x) { return after(x) * 2; }\n\
         void big(void) { __asm__ volatile(\".skip 34000000\"); }\n\
         __attribute__((noinline)) int after(int x) { return x + 40; }\n",
    );
    let object = t.path("big.o");
    compile(gcc, &["-O2", "-fno-toplevel-reorder"], &source, &object);

    let reference = reference_lld_path(Flavor::LdLld);
    if reference.exists() {
        ok(
            Command::new(&reference).arg(&object).args(["-e", "before", "-o"]).arg(t.path("ref.out")),
            "reference ld.lld",
        );
    }
    let ld_lld = bald_as(&t, "ld.lld");
    ok(Command::new(&ld_lld).arg(&object).args(["-e", "before", "-o"]).arg(t.path("lld.out")), "bald ld.lld");
    let ld = bald_as(&t, "ld");
    ok(
        Command::new(&ld).args(["-m", "elf64lppc"]).arg(&object).args(["-e", "before", "-o"]).arg(t.path("gnu.out")),
        "bald ld",
    );
}
