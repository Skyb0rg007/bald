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
    /// A scratch directory with `bald/ld` and `gnu/ld` driver directories;
    /// `None` (test skipped) when gcc or ar is missing.
    fn new() -> Option<Self> {
        Self::with_gnu(Path::new(GNU_LD))
    }

    fn with_gnu(reference: &Path) -> Option<Self> {
        if !works("gcc", &["--version"]) || !works("ar", &["--version"]) {
            eprintln!("skipping: gcc or ar unavailable");
            return None;
        }
        let tmp = tempfile::tempdir().expect("temp dir");
        let dir = tmp.path().to_path_buf();
        for (name, linker) in [("bald", bald_executable()), ("gnu", reference.to_path_buf())] {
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

    /// `<driver> -B<linker>/ -L. <args>`, then runs the program: its output
    /// followed by `needed: <DT_NEEDED other than libc>`, or `link failed:
    /// <diagnostics>`.
    fn link_and_run(&self, linker: &str, driver: &str, out: &str, args: &[&str]) -> String {
        let mut command = Command::new(driver);
        if driver == "clang" {
            command.arg("-fuse-ld=bfd");
        }
        let link = command
            .arg(format!("-B{}/{linker}/", self.dir.display()))
            .arg("-L.")
            .args(args)
            .arg(format!("-Wl,-rpath,{}", self.dir.display()))
            .arg("-o")
            .arg(out)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !link.status.success() {
            return format!("link failed: {}", String::from_utf8_lossy(&link.stderr));
        }
        let run = Command::new(self.dir.join(out)).current_dir(&self.dir).output().unwrap();
        assert!(run.status.success(), "{linker} {out} runtime failed: {run:?}");
        let mut text = String::from_utf8_lossy(&run.stdout).into_owned();
        text.push_str(&format!("needed: {}\n", needed(&self.dir.join(out)).join(" ")));
        text
    }

    /// COMMON probes are optional for claim-file-v2 and retained by legacy hooks.
    fn check_probe(&self, out: &str, args: &[&str], known: &[&str]) -> String {
        let expected = self.link_and_run("gnu", "gcc", &format!("{out}.gnu"), args);
        assert!(known.contains(&expected.as_str()), "GNU probe behavior changed ({out}): {expected:?}");
        let bald = self.link_and_run("bald", "gcc", &format!("{out}.bald"), args);
        if bald == expected { String::new() } else { format!("{out}: GNU gave {expected:?}, bald gave {bald:?}") }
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

/// GNU ld 2.44: a shared library's (strong) definition displaces an IR
/// COMMON exactly as it displaces a native one, whichever comes first: (A)
/// `clang -flto m.o -ld c_ir.o libs.a` - `va` is no longer COMMON when
/// `libs.a` is read, so its member `s.o` (`va = 303`, a constructor) is not
/// loaded: `101 101 -`; (B) `c_ir.o m.o -ldw -Wl,--as-needed -ld`, with
/// `libdw.so`'s weak `va` (which does not displace a COMMON) - `libd.so`'s
/// strong definition does, so it is needed (the copy then comes from
/// `libdw.so`, first in load order): `153 153`, `libdw.so libd.so`; (C)
/// `c_ir.o -Wl,--as-needed -ld -Wl,--no-as-needed m.o -ld6` with `m.o`
/// holding an unrelated COMMON `vb` - `libd.so` displaced `va`'s COMMON and
/// stays needed: `101 101 0`.
#[test]
fn gnu_clang_lto_ir_common_is_displaced_by_a_shared_definition() {
    let Some(case) = Case::new() else { return };
    if !case.lto("clang") {
        eprintln!("skipping: clang LLVMgold LTO unavailable");
        return;
    }
    case.write("d.c", "long va[1] = {101};\n");
    case.write("d6.c", "long va[1] = {106};\n");
    case.write("dw.c", "__attribute__((weak)) long va[1] = {153};\n");
    case.write("c.c", "__attribute__((common)) long va[1];\nlong gc(void) { return va[0]; }\n");
    case.write(
        "s.c",
        "#include <stdio.h>\nlong va[1] = {303};\nlong gs(void) { return va[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s\"); }\n",
    );
    case.write(
        "ma.c",
        "#include <stdio.h>\nextern long va[];\nlong gc(void);\nlong gs(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %ld %s\\n\", va[0], gc(), gs ? \"s\" : \"-\"); return 0; }\n",
    );
    case.write(
        "mb.c",
        "#include <stdio.h>\nextern long va[];\nlong gc(void);\n\
         int main(void) { printf(\"%ld %ld\\n\", va[0], gc()); return 0; }\n",
    );
    case.write(
        "mc.c",
        "#include <stdio.h>\nextern long va[];\n__attribute__((common)) long vb[1];\nlong gc(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", va[0], gc(), vb[0]); return 0; }\n",
    );
    for lib in ["d", "d6", "dw"] {
        case.run("gcc", &["-O1", "-fPIC", "-shared", &format!("{lib}.c"), "-o", &format!("lib{lib}.so")]);
    }
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "s.c", "ma.c", "mb.c", "mc.c"]);
    case.run("ar", &["rcs", "libs.a", "s.o"]);
    case.run("clang", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c.c", "-o", "c_ir.o"]);
    assert_clean(&[
        case.check(
            "clang",
            "archive",
            &["-O1", "-pie", "-flto", "-Wl,--no-as-needed", "ma.o", "-ld", "c_ir.o", "libs.a"],
            "101 101 -\nneeded: libd.so\n",
            "libd.so displaced the IR COMMON, so libs.a(s.o) must not be loaded",
        ),
        case.check(
            "clang",
            "after_weak",
            &["-O1", "-pie", "-flto", "-Wl,--no-as-needed", "c_ir.o", "mb.o", "-ldw", "-Wl,--as-needed", "-ld"],
            "153 153\nneeded: libdw.so libd.so\n",
            "libd.so's strong definition displaced the IR COMMON, so it is needed",
        ),
        case.check(
            "clang",
            "native_common",
            &["-O1", "-pie", "-flto", "c_ir.o", "-Wl,--as-needed", "-ld", "-Wl,--no-as-needed", "mc.o", "-ld6"],
            "101 101 0\nneeded: libd.so libd6.so\n",
            "libd.so displaced the IR COMMON, so it is needed and va binds to it",
        ),
    ]);
}

/// GNU ld 2.44: a non-default-visibility reference cannot be satisfied by a
/// shared library, so `gcc -flto r_ir.o -ld libw.a m.o` (`r_ir.o` reading
/// `extern long va[] __attribute__((visibility( "protected")))`, `libd.so`
/// defining `va`, `libw.a(w.o)` a weak `va = 202` with a constructor) still
/// has `va` undefined when `libw.a` is read and loads `w.o`: `ctor w`,
/// `202`.
#[test]
fn gnu_gcc_lto_protected_ir_reference_extracts_an_archive_definition_despite_a_library() {
    let Some(case) = Case::new() else { return };
    if !case.lto("gcc") {
        eprintln!("skipping: gcc LTO unavailable");
        return;
    }
    case.write(
        "r.c",
        "extern long va[] __attribute__((visibility(\"protected\")));\nlong gr(void) { return va[0]; }\n",
    );
    case.write("d.c", "long va[1] = {101};\n");
    case.write(
        "w.c",
        "#include <stdio.h>\n__attribute__((weak)) long va[1] = {202};\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor w\"); }\n",
    );
    case.write("m.c", "#include <stdio.h>\nlong gr(void);\nint main(void) { printf(\"%ld\\n\", gr()); return 0; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "w.c", "m.c"]);
    case.run("ar", &["rcs", "libw.a", "w.o"]);
    case.run("gcc", &["-O1", "-fPIE", "-flto", "-c", "r.c", "-o", "r_ir.o"]);
    assert_clean(&[case.check(
        "gcc",
        "protected",
        &["-O1", "-pie", "-flto", "-Wl,--no-as-needed", "r_ir.o", "-ld", "libw.a", "m.o"],
        "ctor w\n202\nneeded: libd.so\n",
        "the protected IR reference cannot bind to libd.so, so libw.a(w.o) must be loaded",
    )]);
}

/// GNU ld 2.44: `gcc -flto u_ir.o -Wl,--as-needed -lS1 -Wl,--no-as-needed m.o
/// -lS4` (`u_ir.o` an unrelated IR object, native `m.o` calling `h0`,
/// `libS1.so` and `libS4.so` both defining `h0@@V1`): nothing references `h0`
/// when `libS1.so` is read, so it is not needed; `m.o`'s call binds to
/// `libS4.so`. The plugin's reload of the libraries after the first claimed
/// file does not bring `libS1.so` back, because `libS4.so` already defines
/// `h0` (with the same version, or when either library alone is versioned):
/// `h0 S4`, only `libS4.so` needed. Only when both libraries are unversioned
/// does GNU ld bind to `libS1.so`.
#[test]
fn gnu_lto_reload_does_not_need_an_as_needed_library_for_a_name_a_later_versioned_library_defines() {
    let Some(case) = Case::new() else { return };
    case.write("d1.c", "#include <stdio.h>\nvoid h0(void) { puts(\"h0 S1\"); }\n");
    case.write("d4.c", "#include <stdio.h>\nvoid h0(void) { puts(\"h0 S4\"); }\n");
    case.write("s.map", "V1 { global: *; };\n");
    case.write("m.c", "void h0(void);\nint main(void) { h0(); return 0; }\n");
    case.write("u.c", "int unrelated(void) { return 1; }\n");
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d1.c", "-o", "libS1.so", "-Wl,--version-script=s.map"]);
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d4.c", "-o", "libS4.so", "-Wl,--version-script=s.map"]);
    case.run("gcc", &["-O1", "-fPIE", "-c", "m.c"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("u_{driver}.o");
        case.run(driver, &["-O1", "-flto", "-fPIE", "-c", "u.c", "-o", &ir]);
        let lines: &[(&str, &[&str])] = &[
            ("explicit", &["-Wl,--as-needed", "-lS1", "-Wl,--no-as-needed", "m.o", "-lS4"]),
            ("ubuntu_default", &["-lS1", "m.o", "-lS4"]),
        ];
        for (label, tail) in lines {
            let mut args = vec!["-O1", "-pie", "-flto", "-Wl,--as-needed", &ir];
            args.extend_from_slice(tail);
            failures.push(case.check(
                driver,
                &format!("{label}_{driver}"),
                &args,
                "h0 S4\nneeded: libS4.so\n",
                "libS4.so already defines h0@@V1 when the plugin reloads libS1.so",
            ));
        }
    }
    assert_clean(&failures);
}

/// GNU ld 2.44: `gcc -flto m.o w_ir.o libs.a c.o` - after code generation
/// `w_ir.o`'s weak `var1 = 201` is an ordinary weak definition, `c.o`'s
/// COMMON overrides it, and the plugin's rescan of the inputs after the
/// first claimed file finds `var1` COMMON when it reaches `libs.a`, so it
/// loads `s.o` (`var1 = 302`, a constructor) as a COMMON upgrade: `ctor s`,
/// `302 302 302 302`.
#[test]
fn gnu_lto_rescan_upgrades_a_common_that_displaced_an_ir_weak_definition() {
    let Some(case) = Case::new() else { return };
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long var1[];\nlong gw(void);\nlong gs(void) __attribute__((weak));\n\
         long gc(void);\nint main(void) {\n  printf(\"%ld %ld %ld %ld\\n\", var1[0], gw(), gs ? gs() : -1L, gc());\n\
         return 0;\n}\n",
    );
    case.write("w.c", "__attribute__((weak)) long var1[1] = {201};\nlong gw(void) { return var1[0]; }\n");
    case.write(
        "s.c",
        "#include <stdio.h>\nlong var1[1] = {302};\nlong gs(void) { return var1[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor s\"); }\n",
    );
    case.write("c.c", "__attribute__((common)) long var1[1];\nlong gc(void) { return var1[0]; }\n");
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c", "s.c", "c.c"]);
    case.run("ar", &["rcs", "libs.a", "s.o"]);
    let mut failures = Vec::new();
    for driver in ["gcc", "clang"] {
        if !case.lto(driver) {
            eprintln!("skipping {driver}: no -flto support");
            continue;
        }
        let ir = format!("w_{driver}.o");
        case.run(driver, &["-O1", "-fPIE", "-flto", "-c", "w.c", "-o", &ir]);
        failures.push(case.check(
            driver,
            &format!("ir_weak_{driver}"),
            &["-O1", "-pie", "-flto", "m.o", &ir, "libs.a", "c.o"],
            "ctor s\n302 302 302 302\nneeded: \n",
            "c.o's COMMON displaced the IR weak definition, so the rescan must upgrade it from libs.a",
        ));
    }
    assert_clean(&failures);
}

/// A shared definition cannot displace a hidden COMMON. A legacy GCC hook
/// keeps the optional probe's constructor/function; claim-file-v2 drops them.
/// Preserve exact zero-value, weak-binding and DT_NEEDED checks against GNU.
#[test]
fn gnu_gcc_lto_hidden_common_beside_a_shared_definition_still_probes_an_ir_member() {
    let Some(reference) = bald_test_support_elf::elf_script::system_ld_path() else {
        eprintln!("skipping: GNU reference unavailable for plugin-dependent probe behavior");
        return;
    };
    let Some(case) = Case::with_gnu(&reference) else { return };
    if !case.lto("gcc") {
        eprintln!("skipping: gcc LTO unavailable");
        return;
    }
    case.write(
        "c0.c",
        "__attribute__((common, visibility(\"hidden\"))) long var1[1];\nlong g0(void) { return var1[0]; }\n",
    );
    case.write("d.c", "long var1[1] = {102};\n");
    case.write(
        "c4.c",
        "#include <stdio.h>\n__attribute__((common)) long var1[1];\nlong g4(void) { return var1[0]; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor c4\"); }\n",
    );
    case.write(
        "m.c",
        "#include <stdio.h>\nextern long var1[];\nlong g0(void);\nlong g4(void) __attribute__((weak));\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", var1[0], g0(), g4 ? g4() : -1L); return 0; }\n",
    );
    case.run("gcc", &["-O1", "-fPIC", "-shared", "d.c", "-o", "libd.so"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-c", "m.c", "c0.c"]);
    case.run("gcc", &["-O1", "-fPIE", "-fcommon", "-flto", "-c", "c4.c", "-o", "c4_ir.o"]);
    case.run("ar", &["rcs", "libc4.a", "c4_ir.o"]);
    assert_clean(&[case.check_probe(
        "hidden_common",
        &["-O1", "-pie", "-flto", "-Wl,--no-as-needed", "m.o", "c0.o", "-ld", "libc4.a"],
        &["ctor c4\n0 0 0\nneeded: libd.so\n", "0 0 -1\nneeded: libd.so\n"],
    )]);
}
