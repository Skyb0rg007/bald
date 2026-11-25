#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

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

fn bald_lld(dir: &Path) -> PathBuf {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit40-lldres-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O1 -fPIE`
/// plus `flags`.
fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIE"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

/// Build `lib<stem>.so` (soname `lib<stem>.so`) from `source` with the
/// reference LLD.
fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

/// Link a PIE with clang through `linker` and run it: `Ok(stdout)` or
/// `Err(link diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let linked = Command::new("clang")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .args(["-pie", "-L."])
        .args(args)
        .arg("-Wl,-rpath,$ORIGIN")
        .arg("-o")
        .arg(out)
        .output()
        .expect("spawn clang");
    if !linked.status.success() {
        return Err(String::from_utf8_lossy(&linked.stderr).into_owned());
    }
    let ran = Command::new(dir.join(out)).output().expect("run program");
    if !ran.status.success() {
        return Err(format!("program failed: {}", String::from_utf8_lossy(&ran.stderr)));
    }
    Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
}

/// LLD 23 redirects the bitcode program's reference to `fn1` to `__wrap_fn1`
/// (`addWrappedSymbols`), and a shared definition satisfies it: `main.o
/// libmock.so --wrap=fn1` links and prints `3000`, full or thin LTO, also when
/// another shared library defines `fn1` itself.
///
/// The surviving-IR-reference check charges the unwrapped original name
/// although every reference was redirected to the shared `__wrap_fn1`.
#[test]
fn lld_lto_wrapped_reference_binds_to_a_wrapper_in_a_shared_library() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = scratch("dso-wrapper");
    shared(&dir, "mock", "int __wrap_fn1(void) { return 3000; }\n");
    let main = "#include <stdio.h>\nint fn1(void);\nint main(void) { printf(\"%d\\n\", fn1()); return 0; }\n";
    compile(&dir, "main", main, &["-flto"]);
    let args = ["-flto", "main.o", "-lmock", "-Wl,--wrap=fn1"];
    let reference = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out");
    assert_eq!(reference.as_deref(), Ok("3000\n"), "reference LLD");
    let bald = link_and_run(&dir, &bald_lld(&dir), &args, "bald.out");
    assert_eq!(bald.as_deref(), Ok("3000\n"), "bald must bind the wrapped call to the shared wrapper");
    let _ = std::fs::remove_dir_all(&dir);
}

/// LLD 23 redirects every reference to `fn1` to `__wrap_fn1`, weak ones
/// included, and marks the wrapper used by a regular object so LTO keeps it.
/// For `main.o f.o --wrap=fn1` (`main.o`, bitcode, declares `fn1` weak, calls
/// `fn1 ? fn1() : -2` and defines `__wrap_fn1` returning 5; `f.o` defines
/// `fn1`) the program prints `5`, full or thin LTO; without `f.o` it prints `5`
/// too.
#[test]
fn lld_lto_weak_wrapped_reference_keeps_its_same_module_wrapper() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = scratch("weak-wrap");
    let main = "#include <stdio.h>\nextern int fn1(void) __attribute__((weak));\n\
                int __wrap_fn1(void) { return 5; }\n\
                int main(void) { printf(\"%d\\n\", fn1 ? fn1() : -2); return 0; }\n";
    compile(&dir, "main", main, &["-flto"]);
    compile(&dir, "f", "int fn1(void) { return 7; }\n", &[]);
    let args = ["-flto", "main.o", "f.o", "-Wl,--wrap=fn1"];
    let reference = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out");
    assert_eq!(reference.as_deref(), Ok("5\n"), "reference LLD");
    let bald = link_and_run(&dir, &bald_lld(&dir), &args, "bald.out");
    assert_eq!(bald.as_deref(), Ok("5\n"), "bald must keep the wrapper the weak reference was redirected to");
    let _ = std::fs::remove_dir_all(&dir);
}

/// In LLD 23 the program's weak reference binds to `libw.so`'s weak `fn1`, and
/// the `-u` root then makes the reference strong (`Symbol::resolve(Undefined)`
/// keeps the strongest reference binding on the `SharedSymbol`): the used,
/// non-weak shared symbol makes the library needed. `main.o --as-needed -lw -u
/// fn1` writes `NEEDED libw.so`, a strong `fn1` import, and prints `9 1`.
#[test]
fn lld_forced_root_over_a_weak_reference_keeps_an_as_needed_weak_definition_library() {
    if !tools(&["clang", "readelf"]) {
        return;
    }
    let dir = scratch("forced-weak");
    shared(&dir, "w", "__attribute__((weak)) int fn1(void) { return 9; }\nint other(void) { return 1; }\n");
    let main = "#include <stdio.h>\nint fn1(void) __attribute__((weak));\n\
                extern int other(void) __attribute__((weak));\n\
                int main(void) { printf(\"%d %d\\n\", fn1 ? fn1() : -1, other ? other() : -1); return 0; }\n";
    compile(&dir, "main", main, &[]);
    let args = ["main.o", "-Wl,--as-needed", "-lw", "-Wl,-u,fn1"];
    let reference = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out");
    assert_eq!(reference.as_deref(), Ok("9 1\n"), "reference LLD");
    let bald = link_and_run(&dir, &bald_lld(&dir), &args, "bald.out");
    assert_eq!(bald.as_deref(), Ok("9 1\n"), "bald must keep libw.so for the forced strong reference");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `.dynsym` names (with version suffixes) of `path` that start with `prefix`.
fn dynamic_names(path: &Path, prefix: &str) -> Vec<String> {
    let out = run_ok(Command::new("llvm-readelf").arg("--dyn-syms").arg(path), "llvm-readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7))
        .filter(|name| name.starts_with(prefix))
        .map(str::to_owned)
        .collect()
}

/// LLD 23 runs `excludeLibs` once before LTO and again after it; the second
/// pass only sees files from archives, so a symbol the LTO object now
/// defines keeps the version that `scanVersionScript` assigned in between.
/// For an excluded *bitcode* member a version-script `global:` match plus
/// any export request therefore exports the definition: `main.o liba.a
/// --exclude-libs=ALL -E --version-script=v.map` exports `g2` with
/// `v.map` = `{ global: *; };`, `{ global: g2; local: *; };` or a named
/// `V1 { ... }` node (as `g2@@V1`), and likewise with
/// `--export-dynamic-symbol=g2` or `--dynamic-list` instead of `-E`. A
/// native member stays unexported in every case.
///
/// is referenced by DSO".)
#[test]
fn lld_lto_excluded_member_is_exported_by_an_anonymous_version_script_and_export_dynamic() {
    if !tools(&["clang", "llvm-ar", "llvm-readelf"]) {
        return;
    }
    let dir = scratch("anon-exclude");
    compile(&dir, "a", "int g2(void) { return 2; }\n", &["-flto"]);
    compile(&dir, "main", "int g2(void);\nint main(void) { return g2() - 2; }\n", &[]);
    run_ok(Command::new("llvm-ar").current_dir(&dir).args(["rcs", "liba.a", "a.o"]), "llvm-ar");
    std::fs::write(dir.join("v.map"), "{ global: *; };\n").unwrap();
    let args = ["-flto", "main.o", "liba.a", "-Wl,--exclude-libs=ALL", "-Wl,-E", "-Wl,--version-script=v.map"];
    let reference = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out");
    assert_eq!(reference.as_deref(), Ok(""), "reference LLD");
    assert_eq!(dynamic_names(&dir.join("ref.out"), "g2"), ["g2"], "LLD 23 exports the LTO-defined g2");
    let bald = link_and_run(&dir, &bald_lld(&dir), &args, "bald.out");
    assert_eq!(bald.as_deref(), Ok(""), "bald link");
    assert_eq!(dynamic_names(&dir.join("bald.out"), "g2"), ["g2"], "bald must export g2 like LLD 23");
    let _ = std::fs::remove_dir_all(&dir);
}
