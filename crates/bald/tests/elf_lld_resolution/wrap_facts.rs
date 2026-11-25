#![cfg(target_os = "linux")]
//! Round-9 audit of `--wrap` in the ld.lld personality after the parallel
//! wrap-fact rewrites, compared with the pinned LLD 23 (clang drives both).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    dir: tempfile::TempDir,
}

impl Work {
    fn new() -> Option<Work> {
        if !Command::new("clang").arg("--version").output().is_ok_and(|out| out.status.success()) {
            eprintln!("skipping: clang not found");
            return None;
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &Path, args: &[&str]) -> Output {
        let out = self.run(program, args);
        assert!(
            out.status.success(),
            "{} {args:?} failed:\n{}",
            program.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn compile(&self, name: &str, source: &str, flags: &[&str]) {
        std::fs::write(self.path(name), source).expect("write source");
        let mut args = vec!["-c", name];
        args.extend_from_slice(flags);
        self.ok(Path::new("clang"), &args);
    }

    fn archive(&self, name: &str, members: &[&str]) {
        let mut args = vec!["rcs", name];
        args.extend_from_slice(members);
        self.ok(Path::new("ar"), &args);
    }

    /// Link with clang, the reference ld.lld or bald under the name ld.lld.
    fn link(&self, bald: bool, output: &str, args: &[&str]) {
        let linker = if bald {
            let dir = self.path("bald-bin");
            let program = dir.join("ld.lld");
            if !program.exists() {
                std::fs::create_dir_all(&dir).expect("create bald dir");
                std::os::unix::fs::symlink(bald_executable(), &program).expect("symlink bald");
            }
            program
        } else {
            reference_lld_path(Flavor::LdLld)
        };
        let ld_path = format!("--ld-path={}", linker.display());
        let mut full = vec!["-fuse-ld=lld", ld_path.as_str(), "-o", output];
        full.extend_from_slice(args);
        self.ok(Path::new("clang"), &full);
    }

    fn stdout(&self, program: &str, args: &[&str]) -> String {
        let out = self.ok(&self.path(program), args);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

fn tool_stdout(tool: &str, args: &[&str], file: &Path) -> String {
    let out = Command::new(tool).args(args).arg(file).output().unwrap_or_else(|err| panic!("run {tool}: {err}"));
    assert!(out.status.success(), "{tool} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The well-known "pin an old glibc symbol version" trick (used by portable
/// binaries and Python wheels to stay below a glibc baseline): the program
/// calls `memcpy`, is linked with `--wrap=memcpy`, and `__wrap_memcpy` calls
/// `memcpy@GLIBC_2.2.5` through `.symver`. No input references
/// `__real_memcpy`, so LLD 23 leaves the original `memcpy` out of the output
/// entirely: `.dynsym` imports only `memcpy@GLIBC_2.2.5` and `.gnu.version_r`
/// lists no GLIBC_2.14. bald's ld.lld mode keeps the unreferenced original as
/// a weak undefined (`bald-resolve-wrap-metadata::transfer` clears its strong
/// reference instead of dropping it) and exports it, so the program imports
/// `memcpy@GLIBC_2.14` (weak) and gains a GLIBC_2.14 version need, which is
/// exactly what the trick exists to avoid (glibc-baseline checkers such as
/// auditwheel or Firefox's check_binary reject it). The same happens for any
/// mock that does not call `__real_X` (cmocka-style `__wrap_open` returning a
/// canned value gives a weak `open@GLIBC_2.2.5` import), in `-shared` outputs
/// too, and in `.symtab`.
#[test]
fn lld_unreferenced_wrapped_original_adds_no_import() {
    let Some(work) = Work::new() else { return };
    work.compile(
        "m.c",
        "#include <stdio.h>\n#include <string.h>\n\
         int main(int c, char **v) { char b[64]; memcpy(b, \"wrapped\", 8); (void)v; printf(\"%s %d\\n\", b, c); return 0; }\n",
        &["-O0", "-fno-builtin", "-fPIE"],
    );
    work.compile(
        "wrap.c",
        "#include <string.h>\n\
         void *memcpy_old(void *, const void *, size_t);\n\
         __asm__(\".symver memcpy_old, memcpy@GLIBC_2.2.5\");\n\
         void *__wrap_memcpy(void *d, const void *s, size_t n) { return memcpy_old(d, s, n); }\n",
        &["-O0", "-fPIE"],
    );
    let mut imports = Vec::new();
    for bald in [false, true] {
        let output = if bald { "bald" } else { "reference" };
        work.link(bald, output, &["m.o", "wrap.o", "-Wl,--wrap=memcpy"]);
        assert_eq!(work.stdout(output, &[]), "wrapped 1\n");
        let dynsym = tool_stdout("readelf", &["--dyn-syms", "-W"], &work.path(output));
        let mut names: Vec<String> = dynsym
            .lines()
            .filter(|line| line.contains(" UND ") && line.contains("memcpy"))
            .filter_map(|line| line.split_whitespace().nth(7).map(str::to_owned))
            .collect();
        names.sort();
        let needs = tool_stdout("readelf", &["-V", "-W"], &work.path(output));
        imports.push((names, needs.contains("GLIBC_2.14")));
    }
    if imports[0] != (vec!["memcpy@GLIBC_2.2.5".to_owned()], false) {
        eprintln!("skipping: host glibc does not version memcpy as expected: {:?}", imports[0]);
        return;
    }
    assert_eq!(imports[1], imports[0], "bald imports the unreferenced wrapped original (bald, reference)");
}

/// Severity: runtime. Input: compiler-generated.
///
/// A test executable that exercises the real implementation directly calls
/// only `__real_foo`, while the build applies the project-wide `--wrap=foo`;
/// the mock (`__wrap_foo`) lives in `libmock.a` and the real `foo` in
/// `libreal.a`, each with a static constructor. LLD's `addWrappedSymbols`
/// first adds the `__wrap_foo` demand (extracting the mock member) and only
/// then pulls in the lazy original for the `__real_` reference, so the mock
/// member precedes the real one and its constructor runs first. bald seeds
/// the real-name demands before the wrapper demands
/// (`bald-resolve-extract/src/engine.rs`: `real_roots.demand(..)` then
/// `.wrappers(..)`; script/`--defsym` reads of the original are also ordered
/// after the wrapper there, while LLD extracts them before wrapping), so the
/// members, their sections and their `.init_array` entries come out in the
/// opposite order and the constructors run in the other order.
#[test]
fn lld_wrap_extracts_wrapper_member_before_real_member() {
    let Some(work) = Work::new() else { return };
    work.compile(
        "t.c",
        "#include <stdio.h>\nint __real_foo(void);\nint main(void) { printf(\"%d\\n\", __real_foo()); return 0; }\n",
        &["-O0"],
    );
    work.compile(
        "mock.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void init(void) { puts(\"mock\"); }\n\
         int __wrap_foo(void) { return 7; }\n",
        &["-O0"],
    );
    work.compile(
        "real.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void init(void) { puts(\"real\"); }\n\
         int foo(void) { return 1; }\n",
        &["-O0"],
    );
    work.archive("libmock.a", &["mock.o"]);
    work.archive("libreal.a", &["real.o"]);
    let mut outputs = Vec::new();
    for bald in [false, true] {
        let output = if bald { "bald" } else { "reference" };
        work.link(bald, output, &["t.o", "-L.", "-lmock", "-lreal", "-Wl,--wrap=foo"]);
        outputs.push(work.stdout(output, &[]));
    }
    assert_eq!(outputs[0], "mock\nreal\n1\n", "reference behaviour changed");
    assert_eq!(outputs[1], outputs[0], "constructor order of extracted members (bald)");
}
