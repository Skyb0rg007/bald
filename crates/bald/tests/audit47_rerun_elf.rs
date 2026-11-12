#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-47 regressions found by re-running the persistent ELF differential
//! harnesses (scratchpad `harness/gnu`, `harness/lld`, `harness/incr`) with
//! the current bald: configs whose behaviour matched the reference linker on
//! the round-44 binary and diverge now.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    /// A scratch directory with `bald/ld` and `gnu/ld` driver directories;
    /// `None` (test skipped) when gcc cannot build `-flto` objects.
    fn new() -> Option<Self> {
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        std::fs::write(dir.join("probe.c"), "int probe(void) { return 0; }\n").unwrap();
        let lto = Command::new("gcc")
            .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
            .current_dir(&dir)
            .output()
            .is_ok_and(|out| out.status.success());
        if !works("gcc", &["--version"]) || !lto {
            eprintln!("skipping: gcc -flto unavailable");
            return None;
        }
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

    fn run(&self, program: &str, args: &[&str]) {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `gcc -B<linker>/ -O1 <args> -o <out>`, then the program's output, or
    /// `link failed: <diagnostics>`.
    fn link_and_run(&self, linker: &str, out: &str, args: &[&str]) -> String {
        let link = Command::new("gcc")
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-O1")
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
        let mut text = String::from_utf8_lossy(&run.stdout).into_owned();
        if !run.status.success() {
            text.push_str(&format!("exit: {}\n", run.status));
        }
        text
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it
    /// still gives `expected`.
    fn check(&self, out: &str, args: &[&str], expected: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run("gnu", &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        self.link_and_run("bald", &format!("{out}.bald"), args)
    }
}

/// Severity: runtime (the program reads 0 instead of the shared library's
/// 12; it read 12 with bald a3b2db9acbb0, round 44). Input:
/// compiler-generated (legacy `-fcommon` C under `-flto`: an IR main
/// references `s`, a shared library weakly defines it, and a later IR object
/// has a tentative definition of `s` that a function of it reads). GNU ld
/// 2.44 lets the weak dynamic definition stand: the tentative definition
/// becomes a COPY-relocated reference to the library's `s`, so every reader
/// sees 12. bald now allocates a fresh zero `s` in the executable (no COPY
/// relocation). Harness buckets `[gcc-lto pie] VIEW l.C1 bald=s:zero
/// gnu=s:s.W & VIEW s.W bald=zero gnu=s.W & WINNER s bald=zero gnu=s.W`
/// (also `n.W`, `l.C2`, and with clang 18 LLVMgold), minimal config
/// `gcc/pie/-/l.U/s.W l.C1`; previously DYNSYM-only (binding of the
/// exported `s`). A strong library definition or a native common still
/// gives 12.
#[test]
fn gnu_lto_ir_common_after_a_weak_shared_definition_reads_the_library_value() {
    let Some(case) = Case::new() else { return };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern long s[];\nlong m2(void);\n\
         int main(void) { printf(\"s=%ld m2=%ld\\n\", s[0], m2()); return 0; }\n",
    );
    case.write("lib.c", "__attribute__((weak)) long s[1] = {12};\n");
    case.write("com.c", "__attribute__((common)) long s[1];\nlong m2(void) { return s[0]; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libw.so", "lib.c", "-o", "libw.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-flto", "-c", "main.c", "-o", "main.o"]);
    case.run("gcc", &["-O1", "-fPIE", "-flto", "-c", "com.c", "-o", "com.o"]);
    let bald = case.check("out", &["-flto", "-pie", "main.o", "libw.so", "com.o"], "s=12 m2=12\n");
    assert_eq!(bald, "s=12 m2=12\n", "the IR tentative definition must yield to the library's weak definition");
}

/// Severity: runtime (the program reads 0 instead of the library's 11 and
/// the library is dropped from DT_NEEDED; bald a3b2db9acbb0 matched GNU ld).
/// Input: compiler-generated (legacy `-fcommon` C under `-flto`: an IR main
/// that only weakly references `s`, an `--as-needed` shared library that
/// defines it, then an IR object with a tentative definition of `s`). GNU ld
/// 2.44 lets the library's definition stand (the library becomes needed and
/// the tentative definition a COPY-relocated reference to it). bald now
/// allocates a fresh zero `s` and drops the library. Harness buckets
/// `[gcc-lto pie] CTOR bald- n.D & VIEW l.C1 bald=s:zero gnu=s:n.D & WINNER
/// s bald=zero gnu=n.D & NEEDED bald- n.D & DYNSYM s ...` (also `l.C2`, an IR
/// weak member `b.W` before the common, `-shared` outputs and clang 18
/// LLVMgold), minimal config `gcc/pie/-/l.WU/n.D l.C1`; these configs
/// matched GNU ld before. With a strong reference in main it still links
/// the library.
#[test]
fn gnu_lto_ir_common_after_an_as_needed_definition_a_weak_reference_names_keeps_the_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern long s[] __attribute__((weak));\nlong m2(void);\n\
         int main(void) { printf(\"s=%ld m2=%ld\\n\", s ? s[0] : -1L, m2()); return 0; }\n",
    );
    case.write("lib.c", "long s[1] = {11};\n");
    case.write("com.c", "__attribute__((common)) long s[1];\nlong m2(void) { return s[0]; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "lib.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-flto", "-c", "main.c", "-o", "main.o"]);
    case.run("gcc", &["-O1", "-fPIE", "-flto", "-c", "com.c", "-o", "com.o"]);
    let args = ["-flto", "-pie", "main.o", "-Wl,--as-needed", "libd.so", "com.o"];
    let bald = case.check("out", &args, "s=11 m2=11\n");
    assert_eq!(bald, "s=11 m2=11\n", "the IR tentative definition must yield to the as-needed library's definition");
}

/// Severity: runtime (the relinked program still contains an archive member
/// nothing selects any more: its code runs and its weak-referenced function
/// is non-null, unlike in a fresh link or under GNU ld). Input:
/// compiler-generated (main stops reading a variable whose only provider is
/// a tentative definition, `-fcommon`, in an archive member; the member also
/// defines a function main references weakly). The re-placing relink
/// (`after PatchProofFailed`) keeps the member; with an initialized
/// definition instead of the COMMON it declines ("d no longer demands its
/// selected archive member") and the full link drops the member. Harness
/// (`harness/incr`) bucket `RUN lines p [gnu] path=REPLACE edit=M.U=-`,
/// minimal config `gnu|pie|-|p=a|M:0----r------z,c:0-----------z,
/// p:0-----------z|p.D=C;M.U=-`; the sampled config
/// `gnu|static|-|p=a|...|p.D=C;c.b=1;M.U=-` matched a fresh link on bald
/// a3b2db9acbb0 (round 44).
#[test]
fn incremental_relink_drops_an_archive_member_whose_common_main_no_longer_reads() {
    let Some(case) = Case::new() else { return };
    let cache = case.dir.join("cache");
    let link = |out: &str, cache: &Path, incremental: bool| {
        let mut command = Command::new("gcc");
        command
            .arg(format!("-B{}/bald/", case.dir.display()))
            .args(["-pie", "main.o", "libp.a", "-o", out])
            .current_dir(&case.dir)
            .env("BALD_CACHE", cache);
        if incremental {
            command.arg("-Wl,--incremental,--no-fork,--stats");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "link {out}: {}", String::from_utf8_lossy(&output.stderr));
        let run = Command::new(case.dir.join(out)).output().unwrap();
        (String::from_utf8_lossy(&run.stdout).into_owned(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern int d[];\nvoid p_rep(void) __attribute__((weak));\n\
         int main(void) { printf(\"d=%d\\n\", d[0]); if (p_rep) p_rep(); return 0; }\n",
    );
    case.write(
        "p.c",
        "#include <stdio.h>\n__attribute__((common)) int d[1];\n\
         void p_rep(void) { printf(\"p linked %d\\n\", d[0]); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "main.c", "p.c"]);
    case.run("ar", &["rcs", "libp.a", "p.o"]);
    assert_eq!(link("prog", &cache, true).0, "d=0\np linked 0\n");
    case.write(
        "main.c",
        "#include <stdio.h>\nvoid p_rep(void) __attribute__((weak));\n\
         int main(void) { printf(\"no d\\n\"); if (p_rep) p_rep(); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "main.c"]);
    let (relinked, stats) = link("prog", &cache, true);
    let (fresh, _) = link("fresh", Path::new("0"), false);
    assert_eq!(fresh, "no d\n", "the fresh link selects no member");
    assert_eq!(relinked, fresh, "the relink keeps a member nothing selects\n{stats}");
}
