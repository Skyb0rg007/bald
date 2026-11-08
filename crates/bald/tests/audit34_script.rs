#![cfg(target_os = "linux")]
//! Round-34 audit: `--defsym` and script assignment corner cases, checked
//! against GNU ld 2.42/2.44 and ld.lld 18/23 (expected values are theirs).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("a.s"), ".text\n.globl _start\n_start: ret\n").unwrap();
        let out = Command::new("as").args(["a.s", "-o", "a.o"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Link `a.o` with bald run as `ld` or `ld.lld`, then return `nm` lines.
    fn link(&self, linker: &str, args: &[&str]) -> String {
        let out = Command::new(self.dir.join(linker))
            .arg("--no-fork")
            .arg("a.o")
            .args(args)
            .args(["-o", "out"])
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "{linker} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        nm(&self.dir.join("out"))
    }
}

fn nm(path: &Path) -> String {
    let out = Command::new("nm").arg(path).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

fn value(symbols: &str, name: &str) -> Option<u64> {
    symbols.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (value, _, symbol) = (fields.next()?, fields.next()?, fields.next()?);
        (symbol == name).then(|| u64::from_str_radix(value, 16).unwrap())
    })
}

/// Severity: wrong-output.
/// Rule: `--defsym .=EXPR` is an assignment to the location counter, not to a
/// symbol named `.`. GNU ld and LLD both accept it and never put a symbol
/// called `.` in the output (with the built-in layout it has no visible
/// effect; before a `-T` script it moves the start address). bald gets this
/// right when a `-T` script is present, but with the default layout it emits
/// a GLOBAL ABS symbol named `.`.
/// Repro: `ld a.o --defsym .=0x500000` -> `nm` shows `0000000000500000 A .`
/// with bald (both personalities); GNU ld 2.42 and ld.lld 23 show no such symbol.
/// Offender: the default-layout `--defsym` path (`bald-args-defsym-order` /
/// defsym symbol creation), which treats the name `.` as a symbol.
#[test]
fn defsym_dot_without_a_script_defines_no_symbol() {
    let case = Case::new();
    for linker in ["ld", "ld.lld"] {
        let symbols = case.link(linker, &["--defsym", ".=0x500000"]);
        assert_eq!(value(&symbols, "."), None, "{linker}: symbol `.` must not exist:\n{symbols}");
    }
}

/// Severity: wrong-output.
/// Rule: GNU ld splices an implicit linker script (a non-object input file
/// parsed as a script) into the statement list at that input's position on
/// the command line, so its assignments precede a later `--defsym`, and
/// `DEFINED(sym)` in the script does not see a `--defsym sym` that follows
/// it (as with `-T`, where bald already agrees).
/// Repro: `implicit.ld` = `x = DEFINED(a) ? 5 : 6;`; `ld a.o implicit.ld
/// --defsym a=1` gives x = 6 with GNU ld 2.42 and 2.44; bald gives 5.
/// Offender: `bald-args-defsym-order` (implicit-script ordering against
/// `--defsym`), which runs the implicit script's assignments after the defsym.
#[test]
fn implicit_script_precedes_a_later_defsym_for_defined() {
    let case = Case::new();
    case.write("implicit.ld", "x = DEFINED(a) ? 5 : 6;\n");
    let symbols = case.link("ld", &["-T", "implicit.ld", "--defsym", "a=1"]);
    assert_eq!(value(&symbols, "x"), Some(6), "-T control:\n{symbols}");
    let symbols = case.link("ld", &["implicit.ld", "--defsym", "a=1"]);
    assert_eq!(value(&symbols, "x"), Some(6), "implicit script:\n{symbols}");
}

/// Severity: wrong-output.
/// Rule: LLD gives every `--defsym` assignment script order 0, so a
/// `DEFINED(name)` anywhere, including inside that defsym's own expression,
/// sees a name the command line defines: LLD's DEFINED is
/// `isDefined() && scriptSymOrder(sym) < order(DEFINED)`.
/// Repro: `ld.lld a.o --defsym a=DEFINED(a)+1` gives a = 2 with ld.lld 18
/// and 23; bald as ld.lld gives 1 (GNU ld gives 1, and bald's GNU mode agrees).
/// Offender: LLD-personality `--defsym` evaluation (`bald-args-defsym-*`),
/// which evaluates DEFINED before the defsym's own symbol exists.
#[test]
fn lld_defsym_sees_its_own_name_as_defined() {
    let case = Case::new();
    let symbols = case.link("ld.lld", &["--defsym", "a=DEFINED(a)+1"]);
    assert_eq!(value(&symbols, "a"), Some(2), "{symbols}");
}
