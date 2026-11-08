#![cfg(target_os = "linux")]
//! Round-31 audit: native (non-LTO) weak-symbol semantics across formats.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn reference_gnu_ld() -> Option<PathBuf> {
    let path = std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from);
    path.exists().then_some(path)
}

/// Severity: runtime. Input: compiler-generated.
/// GNU ld 2.44 (x86-64) resolves an undefined weak symbol that a PIE names
/// only from data words (`int (*hook_ptr)(void) = hook;`, `int *p = &wv;`:
/// `R_X86_64_64` in `.data.rel`) to 0 at link time even under
/// `-z dynamic-undefined-weak`: the option puts the names in `.dynsym` but
/// leaves no dynamic relocation, so the words stay 0 whatever is loaded.
/// bald's GNU personality turns both words into `R_X86_64_64` loader
/// relocations under the option, so an `LD_PRELOAD`ed (or any later-loaded)
/// definition fills them: the same program prints `9 8` with bald and
/// `-1 -1` with GNU ld.
#[test]
fn gnu_pie_dynamic_undefined_weak_still_settles_data_only_references_to_zero() {
    if !tools(&["gcc", "readelf"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nextern int hook(void) __attribute__((weak));\n\
         extern int wv __attribute__((weak));\n\
         int (*volatile hook_ptr)(void) = hook;\nint *volatile wv_ptr = &wv;\n\
         int main(void) { printf(\"%d %d\\n\", hook_ptr ? hook_ptr() : -1, wv_ptr ? *wv_ptr : -1); return 0; }\n",
    )
    .expect("write main.c");
    std::fs::write(dir.join("pre.c"), "int hook(void) { return 9; }\nint wv = 8;\n").expect("write pre.c");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-fPIE", "-c", "main.c"]), "gcc main.c");
    run_ok(
        Command::new("gcc").current_dir(dir).args(["-shared", "-fPIC", "pre.c", "-o", "libpre.so"]),
        "gcc libpre.so",
    );
    let ref_dir = dir.join("ref");
    let bald_dir = dir.join("bald");
    std::fs::create_dir_all(&ref_dir).expect("ref dir");
    std::fs::create_dir_all(&bald_dir).expect("bald dir");
    std::os::unix::fs::symlink(&reference, ref_dir.join("ld")).expect("symlink GNU ld");
    bald_as(&bald_dir, "ld");
    let mut results = Vec::new();
    for (linker_dir, output) in [(ref_dir, "ref.out"), (bald_dir, "bald.out")] {
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}/", linker_dir.display()))
                .args(["-pie", "main.o", "-Wl,-z,dynamic-undefined-weak", "-o", output]),
            output,
        );
        let symbols =
            run_ok(Command::new("readelf").args(["--dyn-syms", "-W"]).arg(dir.join(output)), "readelf dynsym");
        let symbols = String::from_utf8_lossy(&symbols.stdout);
        for name in ["hook", "wv"] {
            assert!(
                symbols.lines().any(|line| line.split_whitespace().last() == Some(name)),
                "-z dynamic-undefined-weak still publishes {name}: {output}\n{symbols}"
            );
        }
        let run =
            Command::new(dir.join(output)).env("LD_PRELOAD", dir.join("libpre.so")).output().expect("run program");
        assert!(run.status.success(), "{output} does not run: {run:?}");
        let relocs = run_ok(Command::new("readelf").args(["-rW"]).arg(dir.join(output)), "readelf -r");
        let relocs = String::from_utf8_lossy(&relocs.stdout).into_owned();
        let named = relocs
            .lines()
            .filter(|line| line.split_whitespace().nth(4).is_some_and(|name| name == "hook" || name == "wv"))
            .count();
        results.push((String::from_utf8_lossy(&run.stdout).into_owned(), named));
    }
    assert_eq!(results[0], ("-1 -1\n".to_owned(), 0), "GNU ld 2.44 settles the data words to 0");
    assert_eq!(results[1], results[0], "bald binds the data words at load time");
}
