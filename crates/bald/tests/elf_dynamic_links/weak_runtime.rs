#![cfg(target_os = "linux")]
//! Audit 34, WEAKRUN (round 15, strict criteria): weak-symbol semantics at
//! run time (undefined weak references in every reference form and output
//! kind, resolved later by a library or staying null; weak definitions
//! overridden by objects, archive members, libraries and `LD_PRELOAD`; weak
//! aliases, `#pragma weak`, weakrefs, `--gc-sections`, `--as-needed`,
//! `-z defs`, version scripts, `-Bsymbolic`, `--wrap`, weak COMMON) on 11
//! targets under qemu-user with glibc 2.39, compared with GNU ld 2.44 and
//! LLD 23. The tests here are minimized divergences that need no sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Compile C `source` for `target` with clang (`-O1` plus `flags`) into `name`.o.
    fn cc(&self, target: &str, flags: &[&str], name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.c")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("clang")
            .arg(format!("--target={target}"))
            .args(["-O1", "-fno-asynchronous-unwind-tables"])
            .args(flags)
            .args(["-c", &format!("{name}.c"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out =
            Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap();
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn readelf(&self, args: &[&str]) -> String {
        let out = Command::new("llvm-readelf").args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Value of the static symbol `name` in `image`.
    fn symbol(&self, image: &str, name: &str) -> u64 {
        let table = self.readelf(&["-s", "-W", image]);
        let line = table
            .lines()
            .find(|line| line.split_whitespace().nth(7) == Some(name))
            .unwrap_or_else(|| panic!("no symbol {name} in {image}:\n{table}"));
        u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
    }

    /// The dynamic relocation records that apply at `offset` in `image`.
    fn records_at(&self, image: &str, offset: u64) -> Vec<String> {
        self.readelf(&["-r", "-W", image])
            .lines()
            .filter(|line| line.split_whitespace().next().and_then(|o| u64::from_str_radix(o, 16).ok()) == Some(offset))
            .map(str::to_string)
            .collect()
    }
}

/// An executable that takes the address of an undefined weak function both
/// in code (`wf ? wf() : 0`, also the PLT call that makes `wf` dynamic) and
/// in a writable data word (`dp`).
const WEAK_DATA_WORD: &str = r#"
extern int wf(void) __attribute__((weak));
int (*dp)(void) = wf;
int main(void) { return wf ? wf() : 0; }
"#;

/// Severity: wrong-output (run time). Category A.
///
/// Reference rule: GNU ld 2.44's ARM, ppc32, s390x and sparc64 back ends
/// resolve an absolute data word naming an undefined weak symbol in a
/// position-dependent executable to 0 at link time and emit no dynamic
/// record for it (only ppc64 keeps a symbolic `R_PPC64_ADDR64`; LLD 23 emits
/// none anywhere), so the word agrees with the code's own `&wf`, which is a
/// link-time 0 as well. bald's GNU mode emits a symbolic `R_ARM_ABS32` /
/// `R_PPC_ADDR32` / `R_390_64` / `R_SPARC_64` record at the word whenever the
/// symbol is in `.dynsym`, so when a library defining `wf` is present at run
/// time (`LD_PRELOAD`, or a newer version of a library the program was
/// linked against) the loader binds the word but not the code: the program
/// sees `dp != 0` while `&wf == 0` (`dp != wf`), and an `&wa[2]` word holds
/// the library's address while the code computes 8. Observed under
/// qemu-user with glibc 2.39 (`-fno-pie` program, `LD_PRELOAD=libw.so`):
/// GNU ld 2.44 prints `dp=null ... eq dp=1`, bald `dp=set ... eq dp=0` and
/// calls through `dp`, on all four targets.
///
/// Repro: `clang --target=armv7a-linux-gnueabihf -fno-pie -c m.c`;
/// `ld -shared s.o -o libs.so`; `ld m.o libs.so -e main`; `readelf -r`
/// shows `R_ARM_ABS32 wf` at `dp` (GNU ld 2.44: none).
///
/// Offender: `crates/bald-reloc-scan/src/lib.rs` `nopie_weak_words` (true
/// for every GNU-mode target except x86, RISC-V, LoongArch and AArch64,
/// although the GNU rule it copies is ppc64's), consumed by
/// `crates/bald-output-dyn-relocs/src/lib.rs` and
/// `crates/bald-layout-dyn-inputs/src/relocations.rs`.
#[test]
fn a34_weakrun_01_gnu_nopie_data_word_naming_an_undefined_weak_gets_no_dynamic_record() {
    if !have("clang") || !have("llvm-readelf") {
        println!("skipping: clang or llvm-readelf missing");
        return;
    }
    let mut bad = Vec::new();
    for (target, interp) in [
        ("armv7a-linux-gnueabihf", "/lib/ld-linux-armhf.so.3"),
        ("powerpc-linux-gnu", "/lib/ld.so.1"),
        ("s390x-linux-gnu", "/lib/ld64.so.1"),
        ("sparc64-linux-gnu", "/lib64/ld-linux.so.2"),
    ] {
        let case = Case::new();
        let main = case.cc(target, &["-fno-pie"], "m", WEAK_DATA_WORD);
        let lib = case.cc(target, &["-fPIC"], "s", "int other(void) { return 1; }\n");
        case.link("ld", &["-shared", &lib, "-o", "libs.so", "-soname", "libs.so"]);
        case.link("ld", &[&main, "libs.so", "-e", "main", "--dynamic-linker", interp, "-o", "e"]);
        let dp = case.symbol("e", "dp");
        let records = case.records_at("e", dp);
        if !records.is_empty() {
            bad.push(format!("{target}: loader record at dp ({dp:#x}): {records:?}"));
        }
    }
    assert!(
        bad.is_empty(),
        "GNU ld 2.44 writes 0 into a non-PIE data word naming an undefined weak, with no dynamic record:\n{}",
        bad.join("\n")
    );
}
