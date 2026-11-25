#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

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

/// Runs `program`; returns its stdout.
fn stdout_of(program: &Path) -> String {
    let output = Command::new(program).output().unwrap();
    assert!(output.status.success(), "{}: {}", program.display(), String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn scratch() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld.lld")).unwrap();
    temp
}

fn link(dir: &Path, linker: Option<&Path>, cache: &str, objects: &[&str], extra: &[&str], out: &str) -> String {
    let ld_path = format!("--ld-path={}", linker.map_or_else(|| dir.join("ld.lld"), Path::to_path_buf).display());
    let mut args = vec!["-fuse-ld=lld", ld_path.as_str()];
    args.extend(objects);
    args.extend(extra);
    args.extend(["-o", out]);
    checked(dir, "clang", cache, &args)
}

/// Under `--icf=safe` LLD folds only sections none of whose symbols clang's
/// `.llvm_addrsig` table marks address-significant, so two functions whose
/// addresses a program takes keep distinct addresses (C requires `f != g`).
#[test]
fn lld_icf_safe_patch_unfolds_functions_an_edit_makes_address_significant() {
    if !tool_available("clang") {
        eprintln!("skipping: clang not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "main.c",
        "#include <stdio.h>\nint f(int), g(int); int c_func(void);\n\
         int main(void) { printf(\"%d %d %d\\n\", f(1), g(2), c_func()); return 0; }\n",
    );
    write("u.c", "int f(int x) { return x * 7 + 3; }\n");
    write("v.c", "int g(int x) { return x * 7 + 3; }\n");
    write("c.c", "int c_func(void) { return 5; }\n");
    let compile = |files: &[&str]| {
        let mut args = vec!["-O1", "-fPIE", "-ffunction-sections", "-c"];
        args.extend(files);
        checked(dir, "clang", "0", &args);
    };
    compile(&["main.c", "u.c", "v.c", "c.c"]);
    let objects = ["main.o", "u.o", "v.o", "c.o"];
    link(dir, None, cache, &objects, &["-Wl,--icf=safe", "-Wl,--incremental,--no-fork"], "prog");
    assert_eq!(stdout_of(&dir.join("prog")), "10 17 5\n");
    write(
        "c.c",
        "int f(int), g(int);\nint (*volatile pf)(int) = f;\nint (*volatile pg)(int) = g;\n\
         int c_func(void) { return pf == pg; }\n",
    );
    compile(&["c.c"]);
    let stats = link(dir, None, cache, &objects, &["-Wl,--icf=safe", "-Wl,--incremental,--no-fork,--stats"], "prog");
    link(dir, Some(&reference_lld_path(Flavor::LdLld)), "0", &objects, &["-Wl,--icf=safe"], "reference");
    assert_eq!(stdout_of(&dir.join("reference")), "10 17 0\n", "the reference LLD");
    link(dir, None, "0", &objects, &["-Wl,--icf=safe", "-Wl,--no-fork"], "fresh");
    assert_eq!(stdout_of(&dir.join("fresh")), "10 17 0\n", "the fresh link");
    assert_eq!(
        stdout_of(&dir.join("prog")),
        "10 17 0\n",
        "the patched program keeps f folded into g though both are now address-significant\n{stats}"
    );
}

/// An object between `--start-lib` and `--end-lib` is loaded, as an archive
/// member is, only when a strong reference asks for a name it defines; a weak
/// reference does not load it and resolves to zero.
#[test]
fn lld_patch_unbinds_a_weak_reference_when_a_lazy_object_is_no_longer_loaded() {
    if !tool_available("gcc") || !tool_available("clang") {
        eprintln!("skipping: gcc or clang not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write(
        "main.c",
        "#include <stdio.h>\nint c_func(int); int f3(int) __attribute__((weak));\n\
         int main(void) { printf(\"%d %s\\n\", c_func(1), f3 ? \"f3 present\" : \"f3 absent\"); return 0; }\n",
    );
    write("lazy.c", "int f3(int x) { return x + 3; }\n");
    write("c.c", "int f3(int);\nint c_func(int x) { return f3(x); }\n");
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-c", "main.c", "lazy.c", "c.c"]);
    let objects = ["main.o", "c.o", "-Wl,--start-lib", "lazy.o", "-Wl,--end-lib"];
    link(dir, None, cache, &objects, &["-Wl,--incremental,--no-fork"], "prog");
    assert_eq!(stdout_of(&dir.join("prog")), "4 f3 present\n");
    write(
        "c.c",
        "int c_func(int x) { volatile int s = 0;\nfor (int i = 0; i < x; i++) s += i * 3;\n\
         return 7 + s * 0; }\n",
    );
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-c", "c.c"]);
    let stats = link(dir, None, cache, &objects, &["-Wl,--incremental,--no-fork,--stats"], "prog");
    link(dir, Some(&reference_lld_path(Flavor::LdLld)), "0", &objects, &[], "reference");
    assert_eq!(stdout_of(&dir.join("reference")), "7 f3 absent\n", "the reference LLD");
    link(dir, None, "0", &objects, &["-Wl,--no-fork"], "fresh");
    assert_eq!(stdout_of(&dir.join("fresh")), "7 f3 absent\n", "the fresh link");
    assert_eq!(
        stdout_of(&dir.join("prog")),
        "7 f3 absent\n",
        "the patched program keeps the lazy object a full link no longer loads\n{stats}"
    );
}
