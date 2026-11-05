#![cfg(target_os = "linux")]
//! Round-12 audit findings from tools that consume linker output (gdb,
//! lldb, valgrind, strace, addr2line/llvm-symbolizer, objcopy/strip,
//! gdb-add-index), comparing bald's GNU and ld.lld personalities with GNU ld
//! 2.44 and LLD 23.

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

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit12-consumers-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// Severity: wrong-output. Input: compiler-generated (`clang -g -O1` of a
/// three-function C program, linked with `-fuse-ld=lld -Wl,-z,noseparate-code`).
///
/// `-z noseparate-code` is LLD's own default (projects pass it explicitly to
/// undo distribution configs or for size). LLD 23 then keeps every read-only
/// section, `.eh_frame_hdr`/`.eh_frame` included, in the first read-only
/// LOAD in front of the code, so the only mappings after the `R E` one that
/// share its file pages are writable. bald's ld.lld personality places
/// `.rodata`/`.eh_frame_hdr`/`.eh_frame` in a second `R` LOAD *after* the
/// code (`R` 0x0, `R E` 0x15c8, `R` 0x2781 at file offset 0x781), which,
/// without padding, maps file page 0 again at a different address. valgrind
/// 3.22 attributes that page to the first `R` mapping, applies the wrong
/// bias to the CFI it reads from `.eh_frame` ("DiCfSI ... outside mapped rx
/// segments (NONE)"), and can no longer unwind through the program: memcheck
/// reports `bad_read` called from `__libc_start_main`/`(below main)`
/// instead of `bad_read` <- `leaky` <- `main`, which also breaks suppression
/// files that match on the caller frames. LLD's output gives the full stack.
#[test]
fn lld_noseparate_code_read_only_data_keeps_valgrind_unwinding() {
    if !available("clang") || !available("valgrind") {
        eprintln!("skipping: clang or valgrind missing");
        return;
    }
    let dir = scratch("vg");
    let src = dir.join("t.c");
    std::fs::write(
        &src,
        "#include <stdlib.h>\n\
         __attribute__((noinline)) int bad_read(int *p, int n) { return p[n]; }\n\
         __attribute__((noinline)) int leaky(void) { int *p = malloc(40); int r = bad_read(p, 10); free(p); return r; }\n\
         int main(void) { return leaky() == 12345; }\n",
    )
    .expect("write source");
    let ld = bald_as(&dir, "ld.lld");
    let exe = dir.join("t");
    run_ok(
        Command::new("clang")
            .env("BALD_CACHE", "0")
            .current_dir(&dir)
            .args(["-g", "-O1", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", ld.display()))
            .arg("-Wl,-z,noseparate-code")
            .arg(&src)
            .arg("-o")
            .arg(&exe),
        "clang + bald ld.lld",
    );
    let out = Command::new("valgrind").arg("-q").arg(&exe).output().expect("run valgrind");
    let report = String::from_utf8_lossy(&out.stderr).into_owned();
    let mut lines = report.lines().skip_while(|line| !line.contains("Invalid read"));
    let stack: Vec<&str> =
        lines.by_ref().skip(1).take_while(|line| line.contains(" at 0x") || line.contains(" by 0x")).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        stack.len() >= 3 && stack[1].contains("leaky") && stack[2].contains("main ("),
        "valgrind cannot unwind the bald ld.lld -z noseparate-code output \
         (LLD 23: bad_read <- leaky <- main):\n{report}"
    );
}
