#![cfg(target_os = "linux")]
//! Round-23 audit of the ld.lld personality after the GNU-focused repair
//! waves that edited shared resolution and LTO crates: differential fuzzing
//! against LLD 23 (archives, `--start-lib`, groups, `--as-needed` DSOs,
//! symbol versions, weak/hidden/protected, C++ COMDATs, clang full/thin LTO,
//! `-u`/`--undefined-glob`/`--export-dynamic-symbol`, scripts, GC/ICF,
//! `-shared`/`-pie`/`-static`/`-r`, x86-64/AArch64/RISC-V).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::{Command, Output};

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
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bald_executable(), bin.join("ld.lld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    /// `clang -c -O1 name.c -o name.o`.
    fn cc(&self, name: &str, source: &str) {
        let c = self.dir.join(format!("{name}.c"));
        std::fs::write(&c, source).unwrap();
        let out = Command::new("clang")
            .args(["-c", "-O1"])
            .arg(&c)
            .arg("-o")
            .arg(self.dir.join(format!("{name}.o")))
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn ar(&self, name: &str, members: &[&str]) {
        let out = Command::new("llvm-ar").arg("rcs").arg(name).args(members).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "llvm-ar {name}");
    }

    fn link(&self, bald: bool, out: &str, args: &[&str]) -> Output {
        let linker = if bald { self.dir.join("bin/ld.lld") } else { reference_lld_path(Flavor::LdLld) };
        Command::new("clang")
            .env("BALD_CACHE", "0")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", linker.display()))
            .arg("-o")
            .arg(out)
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    fn run(&self, exe: &str) -> String {
        let out = Command::new(self.dir.join(exe)).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{exe} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn both(&self, args: &[&str]) -> (String, String) {
        let reference = self.link(false, "prog_ref", args);
        assert!(reference.status.success(), "LLD link of {args:?}: {}", String::from_utf8_lossy(&reference.stderr));
        let bald = self.link(true, "prog_bald", args);
        let bald = if bald.status.success() {
            self.run("prog_bald")
        } else {
            format!("bald refused the link: {}", String::from_utf8_lossy(&bald.stderr))
        };
        (self.run("prog_ref"), bald)
    }
}

/// Severity: runtime. Input: compiler-generated (two static libraries of
/// self-registering plugins pulled in whole with `--undefined-glob='m_a*'`;
/// one plugin probes another's entry point through a weak reference;
/// round-23 ld.lld differential fuzzer seed 1493, reduced).
///
/// LLD 23 handles `--undefined-glob` after reading every input: it snapshots
/// the matching symbols in symbol-table insertion order and then extracts
/// each lazy one. `libL0.a` is read first (lazy `m_a01`), then `libL1.a`
/// (lazy `m_a10`, `m_a13`), so the snapshot is `m_a01, m_a10, m_a13`.
/// Extracting `a01.o` adds only a *weak* undefined `m_a13`, which neither
/// re-inserts the existing lazy symbol nor extracts its member, so `a10.o`
/// is extracted before `a13.o` and the constructors run `ctor a10`,
/// `ctor a13`. bald (which since the round-19 repair orders glob matches by
/// insertion) treats `a01.o`'s weak reference as if it had inserted
/// `m_a13` at `libL0.a`'s position and extracts `a13.o` first (`ctor a13`,
/// `ctor a10`), as LLD only does for a strong reference. Registration order,
/// and the output's section/symbol order, differ from LLD's. The same with
/// two globs (`m_a01`, `m_a1*`), with `--gc-sections`, and for bitcode
/// members.
#[test]
fn lld_undefined_glob_weak_reference_from_extracted_member_keeps_insertion_order() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    for member in ["a10", "a13"] {
        t.cc(
            member,
            &format!(
                "#include <stdio.h>\nlong m_{member}(void) {{ return 1; }}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {member}\"); }}\n"
            ),
        );
    }
    t.cc("a01", "extern long m_a13(void) __attribute__((weak));\nlong m_a01(void) { return m_a13 ? m_a13() : 0; }\n");
    t.cc("a01s", "extern long m_a13(void);\nlong m_a01(void) { return m_a13(); }\n");
    t.cc("main", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n");
    t.ar("libL1.a", &["a10.o", "a13.o"]);
    t.ar("libS0.a", &["a01s.o"]);
    t.ar("libL0.a", &["a01.o"]);
    let (reference, bald) = t.both(&["main.o", "libS0.a", "libL1.a", "-Wl,--undefined-glob=m_a*"]);
    assert_eq!(reference, "ctor a13\nctor a10\nmain\n", "a strong reference extracts a13.o at once");
    assert_eq!(bald, reference, "with a strong reference bald already matches LLD");
    let (reference, bald) = t.both(&["main.o", "libL0.a", "libL1.a", "-Wl,--undefined-glob=m_a*"]);
    assert_eq!(reference, "ctor a10\nctor a13\nmain\n", "LLD 23 keeps the glob snapshot's insertion order");
    assert_eq!(bald, reference, "a weak reference from a glob-extracted member must not move m_a13 earlier");
}

/// Severity: runtime. Input: compiler-generated (a static library of
/// self-registering plugins pulled in with `--undefined-glob='m_a*'`, one of
/// which also provides a function that `--defsym` or an implicit linker
/// script assignment aliases; round-23 ld.lld differential fuzzer seed 1624,
/// reduced).
///
/// LLD 23 runs `handleUndefinedGlob` first and only then
/// `addScriptReferencedSymbolsToSymTable`, which adds the names that
/// `--defsym` and script assignment expressions read. So the glob extracts
/// `a02.o` and then `a03.o` (whose call to `m_b01` extracts `libB.a(b01.o)`),
/// and the expression read `alt_a03` is already defined: constructors run
/// `ctor a02`, `ctor b01`. bald extracts for the expression read before the
/// glob matches, as it does (correctly) for `-u`/`EXTERN`, so `a03.o` and
/// `b01.o` come first (`ctor b01`, `ctor a02`). The same for a `--start-lib`
/// `b01.o`; `PROVIDE` and `EXTERN` already match LLD. Registration order and
/// output section order differ from LLD's.
#[test]
fn lld_expression_reads_extract_after_undefined_glob() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: needs clang and llvm-ar");
        return;
    }
    let t = Case::new();
    for member in ["a02", "b01"] {
        t.cc(
            member,
            &format!(
                "#include <stdio.h>\nlong m_{member}(void) {{ return 1; }}\n\
                 __attribute__((constructor)) static void c(void) {{ puts(\"ctor {member}\"); }}\n"
            ),
        );
    }
    t.cc("a03", "long m_b01(void);\nlong m_a03(void) { return m_b01(); }\nlong alt_a03(void) { return 3; }\n");
    t.cc("main", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n");
    t.ar("libL0.a", &["a02.o", "a03.o"]);
    t.ar("libB.a", &["b01.o"]);
    std::fs::write(t.dir.join("alias.ld"), "f2 = alt_a03;\n").unwrap();
    let line = |extra: &'static str| ["main.o", "libL0.a", "libB.a", "-Wl,--undefined-glob=m_a*", extra];
    let (reference, bald) = t.both(&line("-Wl,-u,alt_a03"));
    assert_eq!(reference, "ctor b01\nctor a02\nmain\n", "-u is handled before the glob");
    assert_eq!(bald, reference, "for -u bald already matches LLD");
    let (reference, bald) = t.both(&line("-Wl,--defsym=f2=alt_a03"));
    assert_eq!(reference, "ctor a02\nctor b01\nmain\n", "LLD 23 adds --defsym reads after the glob");
    assert_eq!(bald, reference, "a --defsym read must not extract ahead of --undefined-glob");
    let (reference, bald) = t.both(&line("alias.ld"));
    assert_eq!(reference, "ctor a02\nctor b01\nmain\n", "LLD 23 adds script reads after the glob");
    assert_eq!(bald, reference, "a script assignment read must not extract ahead of --undefined-glob");
}
