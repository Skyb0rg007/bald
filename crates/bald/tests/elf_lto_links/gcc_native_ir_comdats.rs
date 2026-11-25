#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    // The oracle is pinned to GNU 2.44, but its installation prefix is not.
    // Honor the same reference override as the other GNU integration tests.
    let configured = std::env::var_os("BALD_REFERENCE_GNU_LD").map(PathBuf::from);
    let fallback = PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld");
    configured
        .into_iter()
        .chain([fallback.clone(), PathBuf::from("/usr/bin/ld")])
        .find(|program| {
            Command::new(program).arg("--version").output().is_ok_and(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).lines().next().is_some_and(|line| {
                        line.starts_with("GNU ld ") && line.split_whitespace().last() == Some("2.44")
                    })
            })
        })
        .unwrap_or(fallback)
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and `ref/ld`
/// (GNU ld 2.44) for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit33-gccmix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bald", "ref"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink(bald_executable(), dir.join("bald/ld")).unwrap();
    std::os::unix::fs::symlink(gnu_ld(), dir.join("ref/ld")).unwrap();
    dir
}

/// Compile `source` with `gcc -O1 <flags> -c`; false when gcc (or its LTO
/// support) is unavailable.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) -> bool {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    Command::new("gcc")
        .arg("-O1")
        .args(flags)
        .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
        .current_dir(dir)
        .status()
        .is_ok_and(|status| status.success())
}

/// GNU ld reads the `--as-needed` library while the IR's reference to its
/// default-version definition `use@@V1` is pending, so the library's own
/// undefined reference to `idn` is visible to the plugin: GNU ld 2.44 answers
/// `PREVAILING_DEF_IRONLY_EXP idn` for the IR `main.o`, GCC keeps and exports
/// `idn`, the library becomes needed after LTO and the program prints `idn
/// lib`. That rule decides DT_NEEDED, but the library's references still take
/// part in the plugin's resolution.
#[test]
fn gnu_deferred_versioned_as_needed_library_reference_exports_the_ir_definition() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("versioned-callback");
    if !cc(&dir, "l", &["-fPIC"], "extern void idn(const char *);\nvoid use(void) { idn(\"lib\"); }\n")
        || !cc(
            &dir,
            "main",
            &["-flto"],
            "#include <stdio.h>\nvoid use(void);\n\
             void idn(const char *s) { printf(\"idn %s\\n\", s); }\n\
             int main(void) { use(); return 0; }\n",
        )
    {
        eprintln!("skipping: gcc -flto unavailable");
        return;
    }
    std::fs::write(dir.join("v.map"), "V1 { global: use; local: *; };\n").unwrap();
    // The library comes from GNU ld for both final links.
    ok(
        Command::new("gcc")
            .arg(format!("-B{}", dir.join("ref").display()))
            .args(["-shared", "l.o", "-Wl,--version-script=v.map", "-Wl,-soname,libl.so", "-o", "libl.so"])
            .current_dir(&dir),
        "shared library",
    );
    let mut outputs = Vec::new();
    for linker in ["ref", "bald"] {
        let link = Command::new("gcc")
            .arg(format!("-B{}", dir.join(linker).display()))
            .args(["-O1", "-flto", "main.o", "-Wl,--as-needed", "libl.so", "-Wl,-rpath,$ORIGIN"])
            .args(["-o", &format!("{linker}.out")])
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(link.status.success(), "{linker} link failed: {}", String::from_utf8_lossy(&link.stderr));
        let run = ok(&mut Command::new(dir.join(format!("{linker}.out"))), "program");
        outputs.push(String::from_utf8_lossy(&run.stdout).into_owned());
    }
    assert_eq!(outputs[0], "idn lib\n", "GNU ld 2.44 reference output");
    assert_eq!(outputs[1], outputs[0], "bald output");
    let _ = std::fs::remove_dir_all(&dir);
}

/// For an IR definition whose name an `--as-needed` shared library also
/// defines, GNU ld 2.44 answers `PREVAILING_DEF_IRONLY_EXP`, so GCC may
/// localize an omittable COMDAT copy and the library keeps calling its own:
/// with `libL.so` (`L_1 { global: *; };`) defining the inline `which()` and
/// `g()` returning `which()`, and IR `m.o` defining its own `which()` and
/// printing `which()` and `g()`, GNU ld 2.44 prints `prog lib` and exports no
/// `which`.
#[test]
fn gnu_ir_comdat_also_defined_by_an_as_needed_library_is_not_forced_global() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("as-needed-comdat");
    let header = "inline __attribute__((noinline)) const char *which() { return SIDE; }\n";
    std::fs::write(dir.join("h.hpp"), header).unwrap();
    std::fs::write(dir.join("l.cpp"), "#include \"h.hpp\"\nconst char *g() { return which(); }\n").unwrap();
    std::fs::write(
        dir.join("m.cpp"),
        "#include <cstdio>\n#include \"h.hpp\"\nconst char *g();\n\
         int main() { printf(\"%s %s\\n\", which(), g()); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("l.map"), "L_1 { global: *; };\n").unwrap();
    let compiled = [("l.cpp", ["-fPIC", "-DSIDE=\"lib\""]), ("m.cpp", ["-flto", "-DSIDE=\"prog\""])].iter().all(
        |(source, flags)| {
            Command::new("g++")
                .args(["-O1", "-c", source])
                .args(flags)
                .current_dir(&dir)
                .status()
                .is_ok_and(|status| status.success())
        },
    );
    if !compiled {
        eprintln!("skipping: g++ -flto unavailable");
        return;
    }
    ok(
        Command::new("g++")
            .arg(format!("-B{}", dir.join("ref").display()))
            .args(["-shared", "l.o", "-Wl,--version-script=l.map", "-Wl,-soname,libL.so", "-o", "libL.so"])
            .current_dir(&dir),
        "shared library",
    );
    let mut results = Vec::new();
    for linker in ["ref", "bald"] {
        let out = format!("{linker}.out");
        ok(
            Command::new("g++")
                .arg(format!("-B{}", dir.join(linker).display()))
                .args(["-O1", "-flto", "m.o", "-L.", "-Wl,--as-needed", "-lL", "-Wl,-rpath,$ORIGIN", "-o", &out])
                .current_dir(&dir),
            &format!("{linker} link"),
        );
        let run = ok(&mut Command::new(dir.join(&out)), "program");
        let nm = ok(Command::new("nm").args(["-D", "--defined-only", &out]).current_dir(&dir), "nm -D");
        let exported = String::from_utf8_lossy(&nm.stdout).lines().any(|line| line.ends_with(" _Z5whichv"));
        results.push((String::from_utf8_lossy(&run.stdout).into_owned(), exported));
    }
    assert_eq!(results[0], ("prog lib\n".to_owned(), false), "GNU ld 2.44 reference");
    assert_eq!(results[1], results[0], "bald: (output, exports _Z5whichv)");
    let _ = std::fs::remove_dir_all(&dir);
}
