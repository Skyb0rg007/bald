#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::compiler_archiver;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

fn works(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok_and(|out| out.status.success())
}

impl Case {
    /// A scratch directory with `bald/ld` and `gnu/ld` driver directories;
    /// `None` (test skipped) when gcc or ar is missing.
    fn new() -> Option<Self> {
        if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
            eprintln!("skipping: gcc or ar unavailable");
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

    /// Whether `driver -flto` objects can be built and linked here (for
    /// clang: the LLVM gold plugin is installed).
    fn lto(&self, driver: &str) -> bool {
        self.write("probe.c", "int probe(void) { return 0; }\n");
        let built = Command::new(driver)
            .args(["-flto", "-c", "probe.c", "-o", "probe_ir.o"])
            .current_dir(&self.dir)
            .output()
            .is_ok_and(|out| out.status.success());
        let plugin = driver != "clang"
            || Command::new("clang")
                .arg("-print-file-name=LLVMgold.so")
                .output()
                .is_ok_and(|out| Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_file());
        built && plugin
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn run(&self, program: &str, args: &[&str]) {
        let out = Command::new(program).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// `<driver> -B<linker>/ -O1 <args>`, then runs the program: its output
    /// followed by `needed: <DT_NEEDED other than libc>`, or `link failed:
    /// <diagnostics>`.
    fn link_and_run(&self, linker: &str, driver: &str, out: &str, args: &[&str]) -> String {
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        let link = command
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
        text.push_str(&format!("needed: {}\n", needed(&self.dir.join(out)).join(" ")));
        text
    }

    /// Links with bald; when GNU ld 2.44 is installed, first checks that it
    /// still gives `expected`. Returns a failure line, or an empty string.
    fn check(&self, driver: &str, out: &str, args: &[&str], expected: &str, why: &str) -> String {
        if Path::new(GNU_LD).is_file() {
            let reference = self.link_and_run("gnu", driver, &format!("{out}.gnu"), args);
            assert_eq!(reference, expected, "GNU ld 2.44 reference changed ({out})");
        }
        let bald = self.link_and_run("bald", driver, &format!("{out}.bald"), args);
        if bald != expected {
            return format!("{out}: {why}: expected {expected:?}, bald gave {bald:?}");
        }
        String::new()
    }
}

/// The `DT_NEEDED` entries of `path`, without `libc.so.6`, from `readelf -d`.
fn needed(path: &Path) -> Vec<String> {
    let Ok(out) = Command::new("readelf").arg("-d").arg(path).output() else {
        return vec!["<readelf missing>".to_owned()];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).and_then(|rest| rest.split(']').next()))
        .filter(|name| *name != "libc.so.6")
        .map(str::to_owned)
        .collect()
}

fn assert_clean(failures: &[String]) {
    let failures: Vec<_> = failures.iter().filter(|f| !f.is_empty()).collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

const MAIN_READS_S: &str = "#include <stdio.h>\nextern long s[];\n\
    int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n";

/// GNU ld 2.44: `gcc -flto -pie m.o v_ir.o -Wl,--as-needed libd.so` with
/// `m.o` reading `s`, `v_ir.o` defining `s@@V1` (value 106) and `libd.so`
/// defining `s` (211, its constructor prints `ctor d`): the IR's
/// default-version definition answers `m.o`'s reference, so `libd.so` is not
/// needed: output `s=106`, DT_NEEDED libc only (GCC 13 and clang 18
/// LLVMgold).
#[test]
fn gnu_lto_ir_symver_default_definition_does_not_need_a_later_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write("m.c", MAIN_READS_S);
    case.write(
        "d.c",
        "#include <stdio.h>\nlong s[1] = {211};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor d\"); }\n",
    );
    case.write("v_gcc.c", "__attribute__((symver(\"s@@V1\"))) long s_v1[1] = {106};\n");
    case.write("v_clang.c", "long s_v1[1] = {106};\n__asm__(\".symver s_v1, s@@V1\");\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("v_{driver}_ir.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", &format!("v_{driver}.c"), "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("symver_{driver}"),
            &["-flto", "-pie", "m.o", &ir, "-Wl,--as-needed", "libd.so"],
            "s=106\nneeded: \n",
            "the IR s@@V1 definition answers the reference; libd.so is not needed",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie m.o hc_ir.o v_ir.o`: the COMMON `s` in
/// `hc_ir.o` is overridden by `v_ir.o`'s `s@@V1`, so GNU ld tells
/// liblto_plugin RESOLVED_IR for it (a reference to the IR definition) and
/// GCC binds `hc_ir.o`'s accesses to `s_v1`: `get()` returns 206.
#[test]
fn gnu_gcc_lto_hidden_ir_common_resolves_to_an_ir_symver_default_definition() {
    let Some(case) = Case::new() else { return };
    if !case.lto("gcc") {
        eprintln!("skipping: no gcc -flto support");
        return;
    }
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\n\
         int main(void) { printf(\"s=%ld get=%ld\\n\", s[0], get()); return 0; }\n",
    );
    case.write("hc.c", "__attribute__((common, visibility(\"hidden\"))) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("v.c", "__attribute__((symver(\"s@@V1\"))) long s_v1[1] = {206};\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-flto", "-fPIE", "-c", "hc.c", "-o", "hc_ir.o"]);
    case.run("gcc", &["-O1", "-flto", "-fPIE", "-c", "v.c", "-o", "v_ir.o"]);
    let failure = case.check(
        "gcc",
        "hidden_common",
        &["-flto", "-pie", "m.o", "hc_ir.o", "v_ir.o"],
        "s=206 get=206\nneeded: \n",
        "the hidden COMMON is resolved to the IR s@@V1 definition",
    );
    assert_clean(&[failure]);
}

/// GNU ld 2.44: `gcc -flto -pie m.o libA.a`, `libA.a` = [`t_ir.o` defining
/// `t` (constructor `ctor t`), `c_ir.o` with COMMON `s`, calling `t`
/// (constructor `ctor c`)]. `m.o`'s reference to `s` extracts `c_ir.o` first,
/// its reference to `t` then extracts `t_ir.o`; GNU ld claims the members in
/// that order (`.res`: `libA.a@<c_ir>` before `libA.a@<t_ir>`; LLVMgold's
/// resolution file likewise), and the plugin's output follows it: GCC 13
/// prints `ctor t`, `ctor c`, clang 18 LLVMgold `ctor c`, `ctor t`.
#[test]
fn gnu_lto_member_whose_common_answers_a_reference_is_claimed_before_the_members_it_extracts() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong use(void);\n\
         int main(void) { printf(\"s=%ld use=%ld\\n\", s[0], use()); return 0; }\n",
    );
    case.write(
        "t.c",
        "#include <stdio.h>\nlong t(void) { return 7; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor t\"); }\n",
    );
    case.write(
        "c.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nextern long t(void);\n\
         long use(void) { return s[0] + t(); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor c\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let lib = format!("libA_{driver}.a");
        for src in ["t", "c"] {
            case.run(driver, &["-O1", "-flto", "-fPIE", "-c", &format!("{src}.c"), "-o", &format!("{src}_{driver}.o")]);
        }
        case.run(&compiler_archiver(driver), &["rcs", &lib, &format!("t_{driver}.o"), &format!("c_{driver}.o")]);
        failures.push(case.check(
            driver,
            &format!("order_{driver}"),
            &["-flto", "-pie", "m.o", &lib],
            if driver == "gcc" {
                "ctor t\nctor c\ns=0 use=7\nneeded: \n"
            } else {
                "ctor c\nctor t\ns=0 use=7\nneeded: \n"
            },
            "the COMMON member is claimed before the member its reference extracts",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie m.o c_ir.o -Wl,--as-needed libd.so libA.a`:
/// `libd.so`'s strong definition displaces `c_ir.o`'s COMMON (`.res`:
/// RESOLVED_DYN, `libd.so` needed), so when `libA.a` is read `s` is defined and
/// its member `cm_ir.o` (COMMON `s`, function `more`, constructor `ctor cm`) is
/// not loaded: `s=211 more=absent` (GCC 13 and clang 18 LLVMgold).
#[test]
fn gnu_lto_common_displaced_by_an_as_needed_library_probes_no_later_ir_member() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nextern long more(void) __attribute__((weak));\n\
         int main(void) {\n  printf(\"s=%ld\\n\", s[0]);\n\
         \x20 if (more) puts(\"more=present\"); else puts(\"more=absent\");\n  return 0;\n}\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("d.c", "long s[1] = {211};\n");
    case.write(
        "cm.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nlong more(void) { return s[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor cm\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (c, cm, lib) = (format!("c_{driver}.o"), format!("cm_{driver}.o"), format!("libA_{driver}.a"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "cm.c", "-o", &cm]);
        case.run(&compiler_archiver(driver), &["rcs", &lib, &cm]);
        failures.push(case.check(
            driver,
            &format!("displaced_{driver}"),
            &["-flto", "-pie", "m.o", &c, "-Wl,--as-needed", "libd.so", &lib],
            "s=211\nmore=absent\nneeded: libd.so\n",
            "the shared definition displaced the COMMON; the archive's COMMON member is not loaded",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie m_ir.o -Wl,--as-needed libd.so c_ir.o`,
/// `m_ir.o` calling `get`, `c_ir.o` holding COMMON `s` and `get` returning
/// `s[0]`, `libd.so` defining `s` (111, constructor `ctor d`): the COMMON in
/// a regular (IR) object prevails over the library's definition read before
/// it, and nothing else refers to `libd.so`: output `get=0`, no `DT_NEEDED`
/// on `libd.so` (GCC 13 and clang 18 LLVMgold).
#[test]
fn gnu_lto_reload_does_not_bind_a_later_ir_common_to_an_earlier_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nlong get(void);\nint main(void) { printf(\"get=%ld\\n\", get()); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write(
        "d.c",
        "#include <stdio.h>\nlong s[1] = {111};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor d\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (m, c) = (format!("m_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &m]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("reload_{driver}"),
            &["-flto", "-pie", &m, "-Wl,--as-needed", "libd.so", &c],
            "get=0\nneeded: \n",
            "the later IR COMMON prevails; libd.so is not needed",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44, GCC 13 and clang 18 LLVMgold: `gcc -flto -pie m_ir.o -Wl,--as-needed libw.so
/// -Wl,--no-as-needed libd.so`, `m_ir.o` holding COMMON `s` and printing it, `libw.so` a weak
/// `s` (12, constructor `ctor w`), `libd.so` a strong `s` (21): neither the weak nor a COMMON
/// library definition displaces the program's COMMON, the strong one does - `s` binds to
/// `libd.so` (`s=21`) and `libw.so` is not needed.
#[test]
fn gnu_lto_common_is_displaced_by_a_strong_shared_definition_not_an_earlier_weak_one() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\n\
         int main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write(
        "w.c",
        "#include <stdio.h>\n__attribute__((weak)) long s[1] = {12};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor w\"); }\n",
    );
    case.write("d.c", "long s[1] = {21};\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libw.so", "w.c", "-o", "libw.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("m_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("weak_lib_{driver}"),
            &["-flto", "-pie", &ir, "-Wl,--as-needed", "libw.so", "-Wl,--no-as-needed", "libd.so"],
            "s=21\nneeded: libd.so\n",
            "the strong library definition displaces the COMMON; the weak library is not needed",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -shared r.o libw.so c_ir.o -o libout.so`, native `r.o` reading `s` (`rd`), `libw.so`
/// defining a weak `s` (12), `c_ir.o` a COMMON `s` and `get` returning `s[0]`: a regular object's COMMON
/// prevails over a shared library's (weak) definition, so `libout.so` defines and exports `s`, and a program
/// linked with `libout.so libw.so` prints `get=0 rd=0` (GCC 13 and clang 18 LLVMgold; bald matches with a
/// native `c.o`).
#[test]
fn gnu_lto_shared_output_ir_common_is_not_displaced_by_an_earlier_weak_library_definition() {
    let Some(case) = Case::new() else { return };
    case.write("w.c", "__attribute__((weak)) long s[1] = {12};\n");
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("r.c", "extern long s[];\nlong rd(void) { return s[0]; }\n");
    case.write(
        "p.c",
        "#include <stdio.h>\nlong get(void);\nlong rd(void);\n\
         int main(void) { printf(\"get=%ld rd=%ld\\n\", get(), rd()); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libw.so", "w.c", "-o", "libw.so"]);
    case.run("gcc", &["-O1", "-fPIC", "-c", "r.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "p.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("c_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIC", "-c", "c.c", "-o", &ir]);
        let result = |linker: &str| -> String {
            let lib = format!("libout_{driver}_{linker}.so");
            let mut command = Command::new(driver);
            if driver == "clang" {
                command.arg("-fuse-ld=bfd");
            }
            let link = command
                .arg(format!("-B{}/{linker}/", case.dir.display()))
                .args(["-O1", "-flto", "-shared", &format!("-Wl,-soname,{lib}"), "r.o", "libw.so", &ir, "-o", &lib])
                .current_dir(&case.dir)
                .env("BALD_CACHE", "0")
                .output()
                .unwrap();
            if !link.status.success() {
                return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
            }
            let exe = format!("p_{driver}_{linker}");
            case.run("gcc", &["p.o", &lib, "libw.so", "-o", &exe]);
            let run = Command::new(case.dir.join(&exe)).env("LD_LIBRARY_PATH", &case.dir).output().unwrap();
            String::from_utf8_lossy(&run.stdout).into_owned()
        };
        if Path::new(GNU_LD).is_file() {
            assert_eq!(result("gnu"), "get=0 rd=0\n", "GNU ld 2.44 reference changed ({driver})");
        }
        let bald = result("bald");
        if bald != "get=0 rd=0\n" {
            failures.push(format!("{driver}: the IR COMMON must stay libout.so's own `s`: bald gave {bald:?}"));
        }
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie -Wl,-u,s m_ir.o -Wl,--as-needed libd.so
/// c_ir.o` (`m_ir.o` printing `s[0]`, `libd.so` defining `s` = 111,
/// `c_ir.o` a COMMON `s` and `get`; GCC 13 or clang 18 LLVMgold): the link
/// succeeds, `libd.so` is needed and the program prints `s=111 get=111`;
/// with `-shared` (and an `entry` instead of `main`) the library loads and
/// prints the same.
#[test]
fn gnu_lto_forced_root_displaced_ir_common_links_against_the_as_needed_library() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nlong get(void);\n\
         int main(void) { printf(\"s=%ld get=%ld\\n\", s[0], get()); return 0; }\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write("d.c", "long s[1] = {111};\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (m, c) = (format!("m_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "m.c", "-o", &m]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("forced_{driver}"),
            &["-flto", "-pie", "-Wl,-u,s", &m, "-Wl,--as-needed", "libd.so", &c],
            "s=111 get=111\nneeded: libd.so\n",
            "the link succeeds against libd.so",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie m.o -Wl,--start-group libA.a c.o
/// -Wl,--end-group`, `m.o` weakly referencing `s`, `libA.a` = [`cm_ir.o`:
/// COMMON `s`, `more`, constructor `ctor cm`], native `c.o` a COMMON `s`:
/// the weak reference extracts nothing, and when the group is rescanned `s`
/// is a COMMON that a COMMON (or weak) member does not replace, so `cm_ir.o`
/// is not loaded (no plugin input at all): `s=0 more=absent`.
#[test]
fn gnu_lto_group_rescan_does_not_load_an_ir_common_member_for_a_later_native_common() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[] __attribute__((weak));\n\
         extern long more(void) __attribute__((weak));\n\
         int main(void) {\n  printf(\"s=%ld\\n\", s ? s[0] : -1L);\n\
         \x20 puts(more ? \"more=present\" : \"more=absent\");\n  return 0;\n}\n",
    );
    case.write("c.c", "__attribute__((common)) long s[1];\nlong get(void) { return s[0]; }\n");
    case.write(
        "cm.c",
        "#include <stdio.h>\n__attribute__((common)) long s[1];\nlong more(void) { return s[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor cm\"); }\n",
    );
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "c.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (ir, lib) = (format!("cm_{driver}.o"), format!("libA_{driver}.a"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "cm.c", "-o", &ir]);
        case.run(&compiler_archiver(driver), &["rcs", &lib, &ir]);
        failures.push(case.check(
            driver,
            &format!("group_{driver}"),
            &["-flto", "-pie", "m.o", "-Wl,--start-group", &lib, "c.o", "-Wl,--end-group"],
            "s=0\nmore=absent\nneeded: \n",
            "the group rescan loads no COMMON-only IR member",
        ));
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto -pie m.o -Wl,--as-needed libd.so w_ir.o c_ir.o`, `m.o`
/// printing `s[0]`, `libd.so` defining `s` (111), `w_ir.o` a weak `s` (5), `c_ir.o` a
/// COMMON `s`: the COMMON displaces the IR weak definition, and when GNU ld reloads the
/// inputs after the plugin the library's definition takes the COMMON's place: `s=111`,
/// `libd.so` needed (GCC 13 and clang 18 LLVMgold).
#[test]
fn gnu_lto_reload_lets_an_earlier_as_needed_library_replace_a_common_that_displaced_an_ir_weak_definition() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long s[];\nint main(void) { printf(\"s=%ld\\n\", s[0]); return 0; }\n",
    );
    case.write("d.c", "long s[1] = {111};\n");
    case.write("w.c", "__attribute__((weak)) long s[1] = {5};\nlong w(void) { return s[0]; }\n");
    case.write("c.c", "__attribute__((common)) long s[1];\nlong c(void) { return s[0]; }\n");
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "-Wl,-soname,libd.so", "d.c", "-o", "libd.so"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let (w, c) = (format!("w_{driver}.o"), format!("c_{driver}.o"));
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "w.c", "-o", &w]);
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "c.c", "-o", &c]);
        failures.push(case.check(
            driver,
            &format!("upgrade_{driver}"),
            &["-flto", "-pie", "m.o", "-Wl,--as-needed", "libd.so", &w, &c],
            "s=111\nneeded: libd.so\n",
            "the reloaded library replaces the COMMON that displaced the IR weak definition",
        ));
    }
    assert_clean(&failures);
}
