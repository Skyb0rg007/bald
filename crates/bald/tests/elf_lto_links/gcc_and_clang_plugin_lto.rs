#![cfg(target_os = "linux")]
//! Round-10 audit of LTO in the GNU and ld.lld personalities (GCC's
//! liblto_plugin through collect2, clang full/ThinLTO through LLVMgold),
//! compared with GNU ld 2.44 and the pinned LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    dir: tempfile::TempDir,
}

impl Work {
    fn new(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success()) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write source");
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// A directory holding `name` as a symlink to bald, for compiler drivers.
    fn bald_dir(&self, name: &str) -> PathBuf {
        let dir = self.path("bald-bin");
        std::fs::create_dir_all(&dir).expect("create bin dir");
        let link = dir.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
        }
        dir
    }

    fn stdout(&self, program: &str, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.ok(program, args).stdout).into_owned()
    }
}

/// `.dynsym` lines (binding, visibility, section and name) naming `symbol`.
fn dynsym(work: &Work, file: &str, symbol: &str) -> Vec<String> {
    work.stdout("readelf", &["--dyn-syms", "-W", file])
        .lines()
        .filter(|line| line.split_whitespace().nth(7) == Some(symbol))
        .map(|line| line.split_whitespace().skip(4).collect::<Vec<_>>().join(" "))
        .collect()
}

/// Severity: runtime. Input: compiler-generated.
///
/// A program built with clang ThinLTO and `--wrap=compute`, where `compute`
/// is defined in the program's own bitcode and the replacement
/// `__wrap_compute` comes from a shared library (a hook/mock library linked
/// `--as-needed`). LLD's `wrapSymbols` creates the `__wrap_compute` reference
/// with the binding the original symbol had when wrapping happened, before
/// LTO: the bitcode definition is GLOBAL, so the import is a strong
/// `GLOBAL UND __wrap_compute`, `libhooks.so` stays DT_NEEDED and the program
/// prints 1004. bald binds the wrapper reference after code generation, when
/// the ThinLTO backend has turned the wrapped (LinkerRedefined) `compute` into
/// a WEAK definition (`bald-resolve-wrappers::intern` copies the post-LTO
/// rank), so `__wrap_compute` becomes a WEAK import: `--as-needed` then drops
/// `libhooks.so` (only weak references) and the call through the null import
/// crashes. Without `--as-needed` the library stays but the import is still
/// weak, so a missing hook library is not reported at link or load time.
/// Full LTO is not affected (bald and LLD both import it GLOBAL).
#[test]
fn lld_thinlto_wrapped_bitcode_definition_keeps_a_strong_wrapper_import() {
    let Some(work) = Work::new(&["clang", "readelf"]) else {
        return;
    };
    if !reference_lld_path(Flavor::LdLld).is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    work.write(
        "main.c",
        "#include <stdio.h>\nint compute(int x);\nint main(void){ printf(\"%d\\n\", compute(4)); return 0; }\n",
    );
    work.write("compute.c", "int compute(int x){ return x * 2; }\n");
    work.write("hooks.c", "int __wrap_compute(int x){ return x + 1000; }\n");
    work.ok("clang", &["-O2", "-fPIC", "-shared", "hooks.c", "-o", "libhooks.so"]);
    work.ok("clang", &["-flto=thin", "-O2", "-c", "main.c", "compute.c"]);
    let bin = work.bald_dir("ld.lld");
    let ld_path = format!("--ld-path={}", bin.join("ld.lld").display());
    let reference = format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display());
    let link = |ld: &str, out: &str| {
        work.ok(
            "clang",
            &[
                "-fuse-ld=lld",
                ld,
                "-flto=thin",
                "main.o",
                "compute.o",
                "-Wl,--wrap=compute",
                "-Wl,--as-needed",
                "-L.",
                "-lhooks",
                "-Wl,-rpath,$ORIGIN",
                "-o",
                out,
            ],
        );
    };
    link(&reference, "ref");
    link(&ld_path, "out");
    let want = dynsym(&work, "ref", "__wrap_compute");
    assert_eq!(want, ["GLOBAL DEFAULT UND __wrap_compute"], "LLD 23 imports the wrapper strongly");
    let got = dynsym(&work, "out", "__wrap_compute");
    let compute_binding = |image: &str| {
        work.stdout("readelf", &["--syms", "-W", image])
            .lines()
            .find_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.get(7) == Some(&"compute")).then(|| fields[4].to_owned())
            })
            .expect("wrapped compute definition")
    };
    assert_eq!(compute_binding("ref"), "WEAK", "ThinLTO weakens the wrapped definition");
    assert_eq!(compute_binding("out"), "WEAK", "preserve wrapper demand without strengthening compute");
    let run = work.run(&work.path("out"), &[]);
    assert!(
        got == want && String::from_utf8_lossy(&run.stdout) == "1004\n",
        "bald imports {got:?} (LLD 23: {want:?}); program status {:?}, stdout {:?}",
        run.status,
        String::from_utf8_lossy(&run.stdout)
    );
}
