#![cfg(target_os = "linux")]
//! Round-23 audit of the native GNU fast paths (skipped IR/lazy-name scans,
//! weak-referrer history, late COMDAT probing, positional `PROVIDE`
//! bookkeeping): ordinary non-LTO GNU links with `--as-needed` libraries,
//! command-line roots and implicit linker scripts, compared against GNU ld
//! 2.44.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and, when installed, `ref/ld` (GNU ld
/// 2.44), for `gcc -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for sub in ["bald", "ref"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join("ld")).unwrap();
        if gnu_ld().is_file() {
            std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join("ld")).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn reference_gnu(&self) -> bool {
        gnu_ld().is_file()
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// Write `file` and run `gcc <flags> <file> -o <out>`.
    fn gcc(&self, flags: &[&str], file: &str, out: &str, text: &str) {
        self.write(file, text);
        ok(Command::new("gcc").args(flags).args([file, "-o", out]).current_dir(&self.dir), "gcc");
    }

    /// Link `out` with `gcc -B<linker>/ <args>`.
    fn link(&self, linker: &str, out: &str, args: &[&str]) {
        ok(
            Command::new("gcc")
                .arg(format!("-B{}/", self.dir.join(linker).display()))
                .args(args)
                .args(["-o", out])
                .env("BALD_CACHE", "0")
                .current_dir(&self.dir),
            &format!("{linker} link of {out}"),
        );
    }

    fn run(&self, exe: &str) -> String {
        let run = ok(Command::new(self.dir.join(exe)).env("LD_LIBRARY_PATH", &self.dir).current_dir(&self.dir), exe);
        String::from_utf8_lossy(&run.stdout).into_owned()
    }

    fn readelf(&self, flags: &[&str], file: &str) -> String {
        String::from_utf8_lossy(
            &ok(Command::new("readelf").args(flags).arg(file).current_dir(&self.dir), "readelf").stdout,
        )
        .into_owned()
    }
}

/// Severity: runtime. Input: compiler-generated (C program calling `p2`, an
/// object defining `t3`, then an `--as-needed` shared library defining `p2`
/// with a constructor, directly followed by an implicit linker script
/// `PROVIDE(p2 = t3);`: `gcc main.o a00.o -Wl,--as-needed -ls0 defaults.ld`;
/// Ubuntu's GCC passes `--as-needed` by default; found probing the
/// positional PROVIDE bookkeeping fast path, 12eff9de0; an over-reach of the
/// round-22 repair for
/// `audit22_provide::gnu_provide_defined_before_an_as_needed_library_leaves_it_unneeded`).
///
/// GNU ld reads `libs0.so` while `p2` is still undefined (the script comes
/// later on the line), so `--as-needed` keeps the library; the PROVIDE then
/// overrides the shared definition at the end. GNU ld 2.44 writes
/// `NEEDED libs0.so`, runs its constructor and prints `ctor s0`, `main`,
/// `t3@a00`. bald's GNU personality treats the script's definition as
/// visible before the library that immediately precedes it, drops
/// `libs0.so` and the constructor never runs (`main`, `t3@a00`). With any
/// other input between the library and the script (`-ls0 -lm defaults.ld`,
/// `-ls0 b.o defaults.ld`), or with the script first, both linkers agree.
/// The same happens with a constant RHS (`PROVIDE(p2 = 0x10);`).
/// Likely: crates/bald-elf-provide-facts/src/lib.rs (the `FactKind::Assignment`
/// boundary of a script read right after a library) /
/// crates/bald-layout-dyn-select/src/selection.rs (`apply_regular_before`
/// applies a `ScriptDefinition` at the library's own boundary before it).
#[test]
fn gnu_provide_read_right_after_an_as_needed_library_keeps_it_needed() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    case.gcc(
        &["-c"],
        "main.c",
        "main.o",
        "#include <stdio.h>\nextern void p2(void);\nint main(void) { puts(\"main\"); p2(); return 0; }\n",
    );
    case.gcc(&["-c"], "a00.c", "a00.o", "#include <stdio.h>\nvoid t3(void) { puts(\"t3@a00\"); }\n");
    case.gcc(
        &["-fPIC", "-shared", "-Wl,-soname,libs0.so"],
        "s0.c",
        "libs0.so",
        "#include <stdio.h>\nvoid p2(void) { puts(\"p2@s0\"); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s0\"); }\n",
    );
    case.write("defaults.ld", "PROVIDE(p2 = t3);\n");
    let args = ["main.o", "a00.o", "-L.", "-Wl,--as-needed", "-ls0", "defaults.ld", "-Wl,--no-as-needed"];
    let observe = |linker: &str| {
        let exe = format!("{linker}.out");
        case.link(linker, &exe, &args);
        (case.run(&exe), case.readelf(&["-dW"], &exe).contains("[libs0.so]"))
    };
    let expected = ("ctor s0\nmain\nt3@a00\n".to_owned(), true);
    if case.reference_gnu() {
        assert_eq!(observe("ref"), expected, "GNU ld 2.44 keeps libs0.so");
    }
    assert_eq!(
        observe("bald"),
        expected,
        "p2 is still undefined when libs0.so is read, so --as-needed must keep the library"
    );
}

/// Severity: wrong-output. Input: compiler-generated (a shared library
/// linked with a command-line root `-Wl,-u,f5` that nothing defines, beside
/// an unused `--as-needed` shared library whose code calls `f5`:
/// `gcc -shared a.o -Wl,-u,f5 -Wl,--as-needed -lL3`; Ubuntu's GCC passes
/// `--as-needed` by default; round-23 native demand fuzzer seed 230032
/// (`-shared`, no LTO), reduced; also AArch64 and `--undefined=f5`).
///
/// GNU ld forgets the references of an `--as-needed` library it does not
/// keep, so `f5` is left only as the unreferenced `-u` root: it stays in
/// `.symtab` but is not entered in `.dynsym` (as when no library mentions
/// it; without `--as-needed` both linkers export it). bald's GNU
/// personality drops `libL3.so` from `DT_NEEDED` but still exports `f5` as
/// an undefined dynamic symbol, so the library now demands a definition no
/// one provides: linking a program against it with GNU ld fails with
/// "libout.so: undefined reference to `f5'" (and dpkg-shlibdeps-style
/// checks report an unresolved import).
/// Likely: crates/bald-layout-dyn-select / the GNU dynamic-symbol export
/// pass (a forced root's `ref_dynamic` from a dropped as-needed library is
/// not undone with the library).
#[test]
fn gnu_undefined_root_referenced_only_by_a_dropped_library_is_not_exported() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let case = Case::new();
    case.gcc(&["-fPIC", "-c"], "a.c", "a.o", "int g(void) { return 1; }\n");
    case.gcc(
        &["-fPIC", "-shared", "-Wl,-soname,libL3.so"],
        "l3.c",
        "libL3.so",
        "const char *f5(void);\nconst char *h(void) { return f5(); }\n",
    );
    let args = ["-shared", "a.o", "-Wl,-u,f5", "-L.", "-Wl,--as-needed", "-lL3", "-Wl,--no-as-needed"];
    let observe = |linker: &str| {
        let out = format!("lib{linker}.so");
        case.link(linker, &out, &args);
        let dynsym = case.readelf(&["--dyn-syms", "-W"], &out);
        let exported = dynsym.lines().any(|line| line.split_whitespace().nth(7) == Some("f5"));
        (case.readelf(&["-dW"], &out).contains("[libL3.so]"), exported)
    };
    if case.reference_gnu() {
        assert_eq!(observe("ref"), (false, false), "GNU ld 2.44 drops libL3.so and does not export f5");
    }
    assert_eq!(
        observe("bald"),
        (false, false),
        "f5 is referenced only by the dropped libL3.so, so it must not become an undefined dynamic symbol"
    );
}
