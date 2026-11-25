#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

impl Case {
    fn new() -> Option<Self> {
        if !works("clang", &["--version"]) || !works("llvm-ar", &["--version"]) {
            eprintln!("skipping: clang or llvm-ar unavailable");
            return None;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("gnu", PathBuf::from(GNU_LD))] {
            let bin = dir.join(name);
            std::fs::create_dir(&bin).unwrap();
            for alias in ["ld", "ld.bfd"] {
                std::os::unix::fs::symlink(&linker, bin.join(alias)).unwrap();
            }
        }
        Some(Self { _tmp: tmp, dir })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) -> bool {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        if !out.status.success() {
            eprintln!("skipping: {program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
        out.status.success()
    }

    /// `clang -fuse-ld=bfd -B<linker>/ -L. <args> -o <out>`, then runs the
    /// program: its output and its `DT_NEEDED` names, or
    /// `link failed: <diagnostics>`.
    fn link_and_run(&self, linker: &str, out: &str, args: &[&str]) -> String {
        let link = Command::new("clang")
            .arg("-fuse-ld=bfd")
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-L.")
            .args(args)
            .arg("-o")
            .arg(out)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let run =
            Command::new(self.dir.join(out)).current_dir(&self.dir).env("LD_LIBRARY_PATH", &self.dir).output().unwrap();
        let dynamic = Command::new("readelf").args(["-dW", out]).current_dir(&self.dir).output().unwrap();
        let needed: Vec<String> = String::from_utf8_lossy(&dynamic.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1).map(|name| name.trim_end_matches(']').to_owned()))
            .collect();
        format!("{}needed: {}\n", String::from_utf8_lossy(&run.stdout), needed.join(" "))
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it still
    /// gives `expected`.
    fn reference_then_bald(&self, out: &str, args: &[&str], expected: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run("gnu", &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        self.link_and_run("bald", &format!("{out}.bald"), args)
    }
}

/// Rule (GNU ld 2.44 with LLVMgold): once the plugin has added its objects
/// at the position of the first claimed file, GNU ld reloads the inputs
/// after that file, so `--as-needed` libraries there are judged again
/// against the generated objects. `clang -flto=thin main.o -Wl,--as-needed
/// -lS -lA` with IR `main.o` calling `api`, `libS.so` defining `hook` (and a
/// constructor printing `libS loaded`), and `libA.a` = IR `caller.o`
/// (`api` calls `hook`) and IR `hooks.o` (a weak `hook`). ThinLTO keeps
/// `hooks.o`'s weak `hook` global and `caller.o`'s object refers to it
/// undefined, so on the reload `libS.so` defines a name a regular object
/// references and the program's weak definition must be exported: GNU ld
/// records `libS.so` in `DT_NEEDED`, exports `hook` (WEAK), and the program
/// prints `libS loaded` then `api 4`. With full `-flto` (one generated
/// object, `hook` internalized), a strong `hook`, a native `main.o` (the
/// first claimed file is then after `libS.so`) or `-lS` after `-lA`, GNU ld
/// leaves `libS.so` out and bald agrees; LLD 23 leaves it out as well.
#[test]
fn gnu_thinlto_reload_needs_an_as_needed_library_defining_a_weak_ir_default() {
    let Some(case) = Case::new() else { return };
    case.write(
        "s.c",
        "#include <stdio.h>\n\
         __attribute__((constructor)) static void s_init(void) { puts(\"libS loaded\"); }\n\
         int hook(int v) { return v + 100; }\n",
    );
    case.write("caller.c", "int hook(int);\nint api(int v) { return hook(v) * 2; }\n");
    case.write("hooks.c", "__attribute__((weak)) int hook(int v) { return v + 1; }\n");
    case.write(
        "main.c",
        "#include <stdio.h>\nint api(int);\nint main(void) { printf(\"api %d\\n\", api(1)); return 0; }\n",
    );
    if !case.run("clang", &["-O2", "-fPIC", "-shared", "s.c", "-o", "libS.so"])
        || !case.run("clang", &["-O2", "-flto=thin", "-c", "main.c", "caller.c", "hooks.c"])
        || !case.run("llvm-ar", &["rcs", "libA.a", "caller.o", "hooks.o"])
    {
        return;
    }
    // Skip when clang's GNU-ld driver cannot load LLVMgold here.
    case.write("probe.c", "int main(void) { return 0; }\n");
    if !case.run("clang", &["-fuse-ld=bfd", "-flto=thin", "probe.c", "-o", "probe"]) {
        return;
    }
    let args = ["-O2", "-flto=thin", "main.o", "-Wl,--as-needed", "-lS", "-lA"];
    let expected = "libS loaded\napi 4\nneeded: libS.so libc.so.6\n";
    let bald = case.reference_then_bald("app", &args, expected);
    assert_eq!(bald, expected, "the post-plugin reload needs libS.so for the generated objects' `hook`");
}

/// `gcc -B<linker>/ <args>` in `dir`, then runs the program: its output, or
/// `link failed: <diagnostics>`.
fn gcc_link_and_run(dir: &Path, linker: &str, out: &str, args: &[&str]) -> String {
    let link = Command::new("gcc")
        .arg(format!("-B{}/{linker}/", dir.display()))
        .args(args)
        .arg("-o")
        .arg(out)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    if !link.status.success() {
        return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
    }
    let run = Command::new(dir.join(out)).current_dir(dir).output().unwrap();
    String::from_utf8_lossy(&run.stdout).into_owned()
}

/// Rule (GNU ld 2.44): an archive is searched only at its position, so
/// `gcc -ffunction-sections main.o -lA -lB -Wl,--gc-sections` with
/// `main.o` calling `g`, `libB.a(b.o)` defining `g` and an unused `h` that
/// calls `f`, and `libA.a(a.o)` defining `f` with a constructor printing
/// `ctor a`: `a.o` is never loaded, `f` stays undefined, and since `h`'s
/// section is garbage-collected no relocation reports it; the program
/// prints `g 4` only. (Without `--gc-sections` GNU ld reports `f`
/// undefined.)
#[test]
fn gnu_backward_archive_reference_only_from_garbage_collected_code_extracts_nothing() {
    if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
        eprintln!("skipping: gcc or ar unavailable");
        return;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    for (name, linker) in [("bald", bald_executable()), ("gnu", PathBuf::from(GNU_LD))] {
        std::fs::create_dir(dir.join(name)).unwrap();
        std::os::unix::fs::symlink(&linker, dir.join(name).join("ld")).unwrap();
    }
    let sources = [
        (
            "a.c",
            "#include <stdio.h>\nint f(int x) { return x + 1; }\n\
             __attribute__((constructor)) static void ca(void) { puts(\"ctor a\"); }\n",
        ),
        ("b.c", "int f(int);\nint g(int x) { return x * 2; }\nint h(int x) { return f(x) * 3; }\n"),
        ("main.c", "#include <stdio.h>\nint g(int);\nint main(void) { printf(\"g %d\\n\", g(2)); return 0; }\n"),
    ];
    for (name, text) in sources {
        std::fs::write(dir.join(name), text).unwrap();
    }
    let steps: [&[&str]; 3] = [
        &["gcc", "-O2", "-ffunction-sections", "-c", "a.c", "b.c", "main.c"],
        &["ar", "rcs", "libA.a", "a.o"],
        &["ar", "rcs", "libB.a", "b.o"],
    ];
    for step in steps {
        let out = Command::new(step[0]).args(&step[1..]).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "{step:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let args = ["main.o", "-L.", "-lA", "-lB", "-Wl,--gc-sections"];
    let expected = "g 4\n";
    if Path::new(GNU_LD).is_file() {
        let reference = gcc_link_and_run(dir, "gnu", "app.gnu", &args);
        assert_eq!(reference, expected, "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(dir, "bald", "app.bald", &args);
    assert_eq!(bald, expected, "libA.a was searched before anything referenced f, and h is garbage");
}
