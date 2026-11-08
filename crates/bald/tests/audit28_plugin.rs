#![cfg(target_os = "linux")]
//! Round-28 audit of bald's GCC linker-plugin interface (GNU personality)
//! against GNU ld 2.44 driving GCC 13's `liblto_plugin`: the symbol
//! resolutions bald hands the plugin, compared through `-save-temps` `.res`
//! files and the linked programs.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn have_gcc_lto(dir: &Path) -> bool {
    let probe = dir.join("probe.c");
    std::fs::write(&probe, "int main(void){return 0;}\n").unwrap();
    let out = Command::new("gcc").args(["-flto", "-c"]).arg(&probe).arg("-o").arg(dir.join("probe.o")).output();
    if !out.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: gcc -flto unavailable");
        return false;
    }
    true
}

/// Link `sources` with `gcc -B<linker dir>` (an `ld` symlink to `linker`)
/// and return the program's stdout.
fn link_and_run(dir: &Path, linker: &Path, tag: &str, flags: &[&str], sources: &[&str]) -> String {
    let bin = dir.join(tag);
    std::fs::create_dir_all(&bin).unwrap();
    let ld = bin.join("ld");
    if !ld.exists() {
        std::os::unix::fs::symlink(linker, &ld).unwrap();
    }
    let exe = dir.join(format!("{tag}.out"));
    ok(
        Command::new("gcc")
            .arg(format!("-B{}/", bin.display()))
            .args(flags)
            .args(sources)
            .arg("-o")
            .arg(&exe)
            .current_dir(dir)
            .env("BALD_CACHE", "0"),
        &format!("{tag} link"),
    );
    String::from_utf8_lossy(&ok(&mut Command::new(&exe), &format!("{tag} run")).stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated.
///
/// Two GCC IR objects declare the same tentative definition (`-fcommon`)
/// with different sizes: `int table[2];` in the first and `int table[64];`
/// in the second, which writes all 64 elements. GNU ld merges commons by
/// size, so it tells the plugin that the larger one prevails
/// (`PREVAILING_DEF_IRONLY` in the second object, `RESOLVED_IR` in the first)
/// and GCC allocates 256 bytes. bald ranks the two commons as equals and
/// picks the first input (`PREVAILING_DEF_IRONLY` for `table[2]`,
/// `PREEMPTED_IR` for `table[64]`), so GCC emits an 8-byte `table` and the
/// second object's loop overruns into the next `.bss` object (`guard=112`
/// here; AddressSanitizer reports a global-buffer-overflow). Same on
/// x86-64, AArch64 and RISC-V, and in `-shared` links. Found by comparing
/// `-save-temps` resolution files; legacy C code built with `-fcommon -flto`
/// (header-declared globals sized differently per unit) hits it.
/// Likely in `crates/bald-lto-resolution/src/lib.rs` (`settle`: equal-rank
/// IR definitions go to the first input without comparing common sizes).
#[test]
fn gnu_lto_larger_ir_common_prevails_over_an_earlier_smaller_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    if !have_gcc_lto(dir) {
        return;
    }
    std::fs::write(
        dir.join("d1.c"),
        r#"#include <stdio.h>
int table[2];
int guard[64];
void fill(int n);
int main(int argc, char **argv) {
  (void)argv;
  fill(argc * 64);
  int s = 0;
  for (int i = 0; i < 64; i++) s += ((volatile int *)guard)[i];
  printf("guard=%d table=%d\n", s, ((volatile int *)table)[1]);
  return 0;
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("d2.c"),
        "int table[64];\nvoid fill(int n){ for(int i=0;i<n;i++) ((volatile int*)table)[i]=2; }\n",
    )
    .unwrap();
    let flags = ["-O2", "-flto", "-fcommon", "-w"];
    let sources = ["d1.c", "d2.c"];
    let expected = "guard=0 table=2\n";
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(dir, &gnu_ld(), "ref", &flags, &sources), expected, "GNU ld");
    }
    assert_eq!(
        link_and_run(dir, &bald_executable(), "bald", &flags, &sources),
        expected,
        "the larger IR common must prevail so the second object's writes stay inside `table`"
    );
}

/// Link `sources` with `gcc -B<linker dir>` and return the output's
/// defined `.dynsym` names.
fn link_dynsyms(dir: &Path, linker: &Path, tag: &str, flags: &[&str], sources: &[&str]) -> Vec<String> {
    link_and_run(dir, linker, tag, flags, sources);
    let out = ok(Command::new("readelf").args(["-W", "--dyn-syms"]).arg(dir.join(format!("{tag}.out"))), "readelf");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[0].ends_with(':') && fields[6] != "UND" && fields[6] != "Ndx")
                .then(|| fields[7].to_owned())
        })
        .collect();
    names.sort();
    names
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// `--dynamic-list-data` exports an executable's data symbols. For GCC IR,
/// the only definitions the linker knows to be data are commons
/// (`LDPK_COMMON`), so GNU ld tells the plugin a prevailing IR common is
/// `PREVAILING_DEF_IRONLY_EXP` and the common ends up in `.dynsym` (as it
/// does without LTO), where a `dlopen`ed plugin or `dlsym(RTLD_DEFAULT, ...)`
/// finds it. bald matches the dynamic list against IR definitions as
/// functions only (`list.matches(name, false)`), answers
/// `PREVAILING_DEF_IRONLY`, GCC internalizes the common, and `.dynsym` has
/// no `com_data`. Found by comparing `-save-temps` resolution files for
/// `gcc -flto -fcommon -Wl,--dynamic-list-data` (PIE and non-PIE).
/// Likely in `crates/bald-lto-resolution/src/lib.rs` (the IR prevailing-def
/// export decision ignores the data-ness of `LDPK_COMMON`).
#[test]
fn gnu_lto_dynamic_list_data_exports_an_ir_common() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    if !have_gcc_lto(dir) {
        return;
    }
    std::fs::write(
        dir.join("dd.c"),
        r#"#include <stdio.h>
int com_data;
int main(void) { printf("%d\n", com_data); return 0; }
"#,
    )
    .unwrap();
    let flags = ["-O2", "-flto", "-fcommon", "-Wl,--dynamic-list-data"];
    let sources = ["dd.c"];
    if gnu_ld().is_file() {
        let reference = link_dynsyms(dir, &gnu_ld(), "ref", &flags, &sources);
        assert!(reference.iter().any(|name| name == "com_data"), "GNU ld: {reference:?}");
    }
    let bald = link_dynsyms(dir, &bald_executable(), "bald", &flags, &sources);
    assert!(
        bald.iter().any(|name| name == "com_data"),
        "--dynamic-list-data must export the IR common `com_data`: {bald:?}"
    );
}
