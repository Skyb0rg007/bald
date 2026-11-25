#![cfg(target_os = "linux")]
//! Round-44 audit: ELF incremental re-placing found by the exhaustive
//! incremental harness (scratchpad/harness/incr). Each test links an
//! initial program with `--incremental` under a private cache, applies the
//! harness's minimal edit sequence, relinks under the cache, and compares
//! the patched image with a fresh (`BALD_CACHE=0`) bald link and the
//! reference linker of the same final inputs.
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `program` (with `LD_LIBRARY_PATH` = `libraries` when given);
/// returns its stdout.
fn stdout_of(program: &Path, libraries: Option<&Path>) -> String {
    let mut command = Command::new(program);
    if let Some(libraries) = libraries {
        command.env("LD_LIBRARY_PATH", libraries);
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A personality: GNU (`gcc -B<dir>` with an `ld` symlink) or ld.lld
/// (`clang --ld-path=<symlink named ld.lld>`).
#[derive(Clone, Copy, PartialEq)]
enum Personality {
    Gnu,
    Lld,
}

/// A scratch directory with `bald/` (symlinks to bald) and `reference/`
/// (symlinks to the reference linkers).
struct Scratch {
    temp: tempfile::TempDir,
    personality: Personality,
}

impl Scratch {
    /// None when a tool the personality needs is missing.
    fn new(personality: Personality) -> Option<Self> {
        let compiler = if personality == Personality::Gnu { "gcc" } else { "clang" };
        if !tool_available(compiler) || !tool_available("ar") {
            eprintln!("skipping: {compiler} or ar not available");
            return None;
        }
        if personality == Personality::Gnu && !Path::new(GNU_LD).exists() {
            eprintln!("skipping: {GNU_LD} not available");
            return None;
        }
        let temp = tempfile::tempdir().unwrap();
        for side in ["bin-bald", "bin-reference"] {
            std::fs::create_dir(temp.path().join(side)).unwrap();
        }
        let link = |target: PathBuf, side: &str, name: &str| {
            std::os::unix::fs::symlink(target, temp.path().join(side).join(name)).unwrap();
        };
        if personality == Personality::Gnu {
            link(bald_executable(), "bin-bald", "ld");
            link(PathBuf::from(GNU_LD), "bin-reference", "ld");
        } else {
            link(bald_executable(), "bin-bald", "ld.lld");
            link(reference_lld_path(Flavor::LdLld), "bin-reference", "ld.lld");
        }
        Some(Self { temp, personality })
    }

    fn dir(&self) -> &Path {
        self.temp.path()
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir().join(name), text).unwrap();
    }

    /// Compiles `files` with the personality's compiler and `flags`.
    fn compile(&self, flags: &[&str], files: &[&str]) {
        let compiler = if self.personality == Personality::Gnu { "gcc" } else { "clang" };
        let mut args = vec!["-O2", "-w", "-c"];
        args.extend(flags);
        args.extend(files);
        checked(self.dir(), compiler, "0", &args);
    }

    /// Rebuilds archive `name` from `members` (`thin` for `ar T`).
    fn archive(&self, name: &str, members: &[&str], thin: bool) {
        let _ = std::fs::remove_file(self.dir().join(name));
        let mut args = vec![if thin { "rcsT" } else { "rcs" }, name];
        args.extend(members);
        checked(self.dir(), "ar", "0", &args);
    }

    /// Links `args` into `out` through `side` ("bald" or "reference")
    /// under relink cache `cache`; returns stderr.
    fn link(&self, side: &str, cache: &str, args: &[&str], out: &str) -> String {
        let bin = self.dir().join(format!("bin-{side}"));
        let (driver, selector) = if self.personality == Personality::Gnu {
            ("gcc", format!("-B{}", bin.display()))
        } else {
            ("clang", format!("--ld-path={}", bin.join("ld.lld").display()))
        };
        let mut all = vec![selector.as_str()];
        if self.personality == Personality::Lld {
            all.push("-fuse-ld=lld");
        }
        all.extend(args);
        all.extend(["-o", out]);
        checked(self.dir(), driver, cache, &all)
    }

    /// The initial `--incremental` link of `args` into `prog`.
    fn first(&self, args: &[&str]) {
        let cache = self.dir().join("cache");
        let mut all = args.to_vec();
        all.push("-Wl,--incremental,--no-fork");
        self.link("bald", cache.to_str().unwrap(), &all, "prog");
    }

    /// Relinks `args` into `prog` under the cache, and links `fresh`
    /// (bald, `BALD_CACHE=0`) and `reference`. Returns the relink's stats.
    fn relink(&self, args: &[&str]) -> String {
        let cache = self.dir().join("cache");
        let mut all = args.to_vec();
        all.push("-Wl,--incremental,--no-fork,--stats");
        let stats = self.link("bald", cache.to_str().unwrap(), &all, "prog");
        self.link("bald", "0", args, "fresh");
        self.link("reference", "0", args, "reference");
        stats
    }

    /// stdout of `prog`, `fresh` and `reference`.
    fn outputs(&self) -> [String; 3] {
        ["prog", "fresh", "reference"].map(|image| stdout_of(&self.dir().join(image), None))
    }
}

/// The re-place report lines of a relink's stats.
fn path_lines(stats: &str) -> String {
    stats.lines().filter(|line| line.contains("re-place")).collect::<Vec<_>>().join("\n")
}

/// Severity: runtime. Input: compiler-generated.
///
/// An archive member is extracted only for a name that is undefined when
/// the archive is searched; a definition an earlier object gives, weak or
/// not, leaves the member in the archive (GNU ld, LLD, fresh bald). The
/// first link extracts p.o from libp.a for main's call to `f`. An edit
/// gives c.o (an object before the archive) a weak default `f`, the
/// optional-override pattern. A fresh link no longer extracts p.o, so
/// `f()` is c's 101 and p's report is absent. The re-placing patch keeps
/// the member it selected before (it only re-checks selection where a
/// changed object stops referring to a name) and keeps binding `f` to
/// p's strong definition: the program prints `f=102` and runs p's code.
/// The same happens for a thin archive, a `--start-lib` object, every
/// output kind and the ld.lld personality (harness bucket `RUN lines M,p
/// ... edit=c.F=W`, 18 configs of space R1).
#[test]
fn patch_drops_an_archive_member_whose_name_a_changed_object_now_defines_weakly() {
    let Some(s) = Scratch::new(Personality::Gnu) else { return };
    s.write(
        "main.c",
        "#include <stdio.h>\nint f(void); void c_rep(void); void p_rep(void) __attribute__((weak));\n\
         int main(void) { c_rep(); printf(\"f=%d\\n\", f()); if (p_rep) p_rep(); return 0; }\n",
    );
    let c_rep = "#include <stdio.h>\nvoid c_rep(void) { puts(\"c linked\"); }\n";
    s.write("c.c", c_rep);
    s.write("p.c", "#include <stdio.h>\nint f(void) { return 102; }\nvoid p_rep(void) { puts(\"p linked\"); }\n");
    s.compile(&["-fPIE"], &["main.c", "c.c", "p.c"]);
    s.archive("libp.a", &["p.o"], false);
    let args = ["-pie", "main.o", "c.o", "libp.a"];
    s.first(&args);
    assert_eq!(stdout_of(&s.dir().join("prog"), None), "c linked\nf=102\np linked\n");
    s.write("c.c", &format!("{c_rep}__attribute__((weak)) int f(void) {{ return 101; }}\n"));
    s.compile(&["-fPIE"], &["c.c"]);
    let stats = s.relink(&args);
    let [prog, fresh, reference] = s.outputs();
    assert_eq!(reference, "c linked\nf=101\n", "the reference GNU ld");
    assert_eq!(fresh, "c linked\nf=101\n", "the fresh link");
    assert_eq!(
        prog,
        "c linked\nf=101\n",
        "the patch keeps an archive member a full link no longer extracts\n{}",
        path_lines(&stats)
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// An archive is searched where it is on the command line: a name still
/// undefined there extracts the member that defines it, even if an object
/// after the archive defines the name weakly (GNU ld, LLD, fresh bald). The
/// link line is `main.o c.o libp.a q.o`: q.o has a weak default `f`, and
/// libp.a's p.o a strong `f` nothing asks for at first, so p.o stays in
/// the archive. An edit makes c.o call `f`. A fresh link extracts p.o
/// (c's reference is undefined when libp.a is searched) and `f()` is p's
/// 102. The re-placing patch binds the new reference to q's weak
/// definition, which the image already has, and never looks at the
/// archive before it: the program prints `f=103` and p's report is
/// missing. Same for thin archives, `--start-lib` objects and the ld.lld
/// personality (harness buckets `RUN lines c,p ... edit=c.R=c|a`, 30
/// configs of space R1U).
#[test]
fn patch_extracts_an_archive_member_for_a_new_reference_a_later_weak_definition_answers() {
    let Some(s) = Scratch::new(Personality::Gnu) else { return };
    s.write(
        "main.c",
        "#include <stdio.h>\nvoid c_rep(int); void p_rep(void) __attribute__((weak));\n\
         int main(void) { c_rep(0); if (p_rep) p_rep(); return 0; }\n",
    );
    s.write("c.c", "#include <stdio.h>\nvoid c_rep(int x) { printf(\"c f=%d\\n\", x); }\n");
    s.write("p.c", "#include <stdio.h>\nint f(void) { return 102; }\nvoid p_rep(void) { puts(\"p linked\"); }\n");
    s.write("q.c", "__attribute__((weak)) int f(void) { return 103; }\n");
    s.compile(&["-fPIE"], &["main.c", "c.c", "p.c", "q.c"]);
    s.archive("libp.a", &["p.o"], false);
    let args = ["-pie", "main.o", "c.o", "libp.a", "q.o"];
    s.first(&args);
    assert_eq!(stdout_of(&s.dir().join("prog"), None), "c f=0\n");
    s.write("c.c", "#include <stdio.h>\nint f(void);\nvoid c_rep(int x) { printf(\"c f=%d\\n\", x + f()); }\n");
    s.compile(&["-fPIE"], &["c.c"]);
    let stats = s.relink(&args);
    let [prog, fresh, reference] = s.outputs();
    assert_eq!(reference, "c f=102\np linked\n", "the reference GNU ld");
    assert_eq!(fresh, "c f=102\np linked\n", "the fresh link");
    assert_eq!(
        prog,
        "c f=102\np linked\n",
        "the patch binds a new reference to a later weak definition, not the archive member a full link extracts\n{}",
        path_lines(&stats)
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// A shared library may leave a name undefined for the loader to bind
/// (ld.lld's default `--allow-shlib-undefined` for `-shared`): LLD and a
/// fresh bald link then give the library an undefined `.dynsym` entry for
/// `f` and a `GLOB_DAT`/`JUMP_SLOT` relocation its call goes through. p.c
/// defines `f` and calls it; an edit moves the definition out (into
/// libf.so, which the program loads). The re-placing patch removes the
/// export `f` but adds no import for p's remaining call: the patched
/// library has no `f` in `.dynsym` and no relocation naming it, so the call
/// jumps through an unrelocated slot and the program crashes where the
/// fresh library prints `p f=7`. A GNU-personality link of the same edit
/// links in full ("a dynamic relocation names an export that goes").
/// Harness bucket `RUN lines RC=-11,RC=127 [lld] ... edit=P.F=-` (space V1).
#[test]
fn lld_patch_imports_a_name_a_shared_library_stops_defining_but_still_calls() {
    let Some(s) = Scratch::new(Personality::Lld) else { return };
    let dir = s.dir();
    s.write("p.c", "#include <stdio.h>\nint f(void) { return 5; }\nvoid entry(void) { printf(\"p f=%d\\n\", f()); }\n");
    s.write("f.c", "int f(void) { return 7; }\n");
    s.write("drv.c", "void entry(void);\nint main(void) { entry(); return 0; }\n");
    s.compile(&["-fPIC"], &["p.c", "f.c", "drv.c"]);
    checked(dir, "clang", "0", &["-shared", "f.o", "-Wl,-soname,libf.so", "-o", "libf.so"]);
    let args = ["-shared", "p.o", "-Wl,-soname,libx.so"];
    s.first(&args);
    s.write("p.c", "#include <stdio.h>\nint f(void);\nvoid entry(void) { printf(\"p f=%d\\n\", f()); }\n");
    s.compile(&["-fPIC"], &["p.c"]);
    let stats = s.relink(&args);
    let mut outputs = Vec::new();
    for image in ["prog", "fresh", "reference"] {
        let libraries = dir.join(format!("lib-{image}"));
        std::fs::create_dir(&libraries).unwrap();
        std::fs::copy(dir.join(image), libraries.join("libx.so")).unwrap();
        std::fs::copy(dir.join("libf.so"), libraries.join("libf.so")).unwrap();
        let driver = format!("drv-{image}");
        let libx = libraries.join("libx.so");
        let libf = libraries.join("libf.so");
        checked(dir, "clang", "0", &["drv.o", libx.to_str().unwrap(), libf.to_str().unwrap(), "-o", &driver]);
        let output = Command::new(dir.join(&driver)).env("LD_LIBRARY_PATH", &libraries).output().unwrap();
        outputs.push(format!("{:?} {}", output.status.code(), String::from_utf8_lossy(&output.stdout)));
    }
    assert_eq!(outputs[2], "Some(0) p f=7\n", "the reference LLD");
    assert_eq!(outputs[1], "Some(0) p f=7\n", "the fresh link");
    assert_eq!(outputs[0], "Some(0) p f=7\n", "the patched library calls f through no import\n{}", path_lines(&stats));
}

/// Severity: runtime. Input: compiler-generated.
///
/// LLD extracts a lazy member (a thin archive's, or an object between
/// `--start-lib` and `--end-lib`) for a name undefined when it is met, even
/// when a shared library later on the line defines the name too. The link
/// line is `main.o c.o libp.a(thin) libq.so`; nothing asks for `f` at first,
/// so p.o is not loaded. An edit makes c.o call `f`. LLD and a fresh bald
/// link load p.o and bind `f` to its 102. The re-placing patch makes `f` a
/// new import from libq.so (103, and interposable). Likely cause:
/// 6aa2b1c9f made the patch skip thin archives when it reads the other
/// inputs ("a thin archive holds no object") and map an unloaded
/// `--start-lib` object only for names it already counts
/// as differing, so it never sees that an earlier lazy input defines `f`.
/// A regular archive in the same place is handled (the patch extracts the
/// member), and a GNU-personality link declines ("archive and DSO providers
/// need command-line resolution"). Harness space R1S: 20 configs (thin and
/// `--start-lib`, functions and data, pie and -shared).
#[test]
fn lld_patch_loads_a_thin_archive_member_for_a_new_reference_a_later_shared_library_also_defines() {
    let Some(s) = Scratch::new(Personality::Lld) else { return };
    let dir = s.dir();
    s.write(
        "main.c",
        "#include <stdio.h>\nvoid c_rep(int); void p_rep(void) __attribute__((weak));\n\
         int main(void) { c_rep(0); if (p_rep) p_rep(); return 0; }\n",
    );
    s.write("c.c", "#include <stdio.h>\nvoid c_rep(int x) { printf(\"c f=%d\\n\", x); }\n");
    s.write("p.c", "#include <stdio.h>\nint f(void) { return 102; }\nvoid p_rep(void) { puts(\"p linked\"); }\n");
    s.write("q.c", "int f(void) { return 103; }\n");
    s.compile(&["-fPIE"], &["main.c", "c.c", "p.c"]);
    s.compile(&["-fPIC"], &["q.c"]);
    checked(dir, "clang", "0", &["-shared", "q.o", "-Wl,-soname,libq.so", "-o", "libq.so"]);
    s.archive("libp.a", &["p.o"], true);
    let rpath = format!("-Wl,-rpath,{}", dir.display());
    let args = ["-pie", "main.o", "c.o", "libp.a", "libq.so", rpath.as_str()];
    s.first(&args);
    assert_eq!(stdout_of(&dir.join("prog"), None), "c f=0\n");
    s.write("c.c", "#include <stdio.h>\nint f(void);\nvoid c_rep(int x) { printf(\"c f=%d\\n\", x + f()); }\n");
    s.compile(&["-fPIE"], &["c.c"]);
    let stats = s.relink(&args);
    let [prog, fresh, reference] = s.outputs();
    assert_eq!(reference, "c f=102\np linked\n", "the reference LLD");
    assert_eq!(fresh, "c f=102\np linked\n", "the fresh link");
    assert_eq!(
        prog,
        "c f=102\np linked\n",
        "the patch imports f from a later shared library instead of loading the thin archive member\n{}",
        path_lines(&stats)
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// A weak undefined reference does not extract an archive member (GNU ld,
/// LLD, fresh bald): it resolves to zero unless something else loads the
/// definition. main.c calls `f`, which only libp.a's p.o defines, so the
/// first link extracts p.o. An edit makes main's reference weak (the
/// optional-hook pattern, `f ? f() : -1`). A fresh link no longer extracts
/// p.o and prints `f=-1`. The re-placing patch keeps p.o and binds the
/// weak reference to it (`f=102`): its demand check refuses a patch when
/// a changed object stops referring to a member's name ("no longer
/// demands its selected archive member"), but not when the reference only
/// turns weak. Same for the ld.lld personality. The round-42 test
/// `lld_patch_unbinds_a_weak_reference_when_a_lazy_object_is_no_longer_loaded`
/// (now passing) covered a strong reference that goes while a weak one
/// stays. Found by the harness after main.c's edits were un-masked (space
/// R1 second run, edit `M.R=w`).
#[test]
fn patch_drops_an_archive_member_whose_only_reference_turns_weak() {
    let Some(s) = Scratch::new(Personality::Gnu) else { return };
    s.write("main.c", "int f(void); void c_rep(int);\nint main(void) { c_rep(f()); return 0; }\n");
    s.write("c.c", "#include <stdio.h>\nvoid c_rep(int x) { printf(\"f=%d\\n\", x); }\n");
    s.write("p.c", "int f(void) { return 102; }\n");
    s.compile(&["-fPIE"], &["main.c", "c.c", "p.c"]);
    s.archive("libp.a", &["p.o"], false);
    let args = ["-pie", "main.o", "c.o", "libp.a"];
    s.first(&args);
    assert_eq!(stdout_of(&s.dir().join("prog"), None), "f=102\n");
    s.write(
        "main.c",
        "int f(void) __attribute__((weak)); void c_rep(int);\nint main(void) { c_rep(f ? f() : -1); return 0; }\n",
    );
    s.compile(&["-fPIE"], &["main.c"]);
    let stats = s.relink(&args);
    let [prog, fresh, reference] = s.outputs();
    assert_eq!(reference, "f=-1\n", "the reference GNU ld");
    assert_eq!(fresh, "f=-1\n", "the fresh link");
    assert_eq!(prog, "f=-1\n", "the patch keeps an archive member only a weak reference names\n{}", path_lines(&stats));
}
