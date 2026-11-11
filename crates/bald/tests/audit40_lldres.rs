#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-40 audit: ld.lld-personality symbol resolution after the COMMON
//! owner / LTO chronology repairs (`--wrap` with bitcode inputs, COMMON
//! ownership with `--exclude-libs`, `-r` partial links), compared with the
//! pinned LLD 23.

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

/// bald invoked through a symlink called `ld.lld`.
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

/// Severity: rejection. Input: compiler-generated (found while probing the
/// c14abfeda `--wrap`/LTO repair; reduced to C: a unit-test program built
/// with `-flto` that mocks a function with `-Wl,--wrap=fn1`, where the mock
/// `__wrap_fn1` lives in a shared test library rather than in an object).
///
/// LLD 23 redirects the bitcode program's reference to `fn1` to
/// `__wrap_fn1` (`addWrappedSymbols`), and a shared definition satisfies
/// it: `main.o libmock.so --wrap=fn1` links and prints `3000`, full or thin
/// LTO, also when another shared library defines `fn1` itself. A native
/// `main.o`, or the wrapper in a native or bitcode object, links in bald
/// too.
///
/// With a bitcode `main.o` and the wrapper only in a shared library bald
/// refuses: "undefined symbol: fn1 (strong reference from claimed IR)".
/// The surviving-IR-reference check charges the unwrapped original name
/// although every reference was redirected to the shared `__wrap_fn1`.
/// Likely: crates/bald-elf-lto-diagnostics (`check`'s `names`, which are
/// not mapped through `--wrap`), together with c14abfeda's
/// `bald_link_lto_select::wrapping::optimizer_names`, which no longer tells
/// the plugin about `fn1` when no bitcode file defines it.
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

/// Severity: rejection (runtime with `--unresolved-symbols=ignore-all`:
/// the program fails to load, "undefined symbol: __wrap_fn1"). Input:
/// compiler-generated (found by the round-37 ld.lld resolution fuzzer,
/// replayed on x86_64 LTO seed 224 and riscv64 ThinLTO seed 458; reduced to
/// C: an `-flto` test program that declares an optional function weak and
/// mocks it with `--wrap` in the same translation unit).
///
/// LLD 23 redirects every reference to `fn1` to `__wrap_fn1`, weak ones
/// included, and marks the wrapper used by a regular object so LTO keeps
/// it. For `main.o f.o --wrap=fn1` (`main.o`, bitcode, declares `fn1`
/// weak, calls `fn1 ? fn1() : -2` and defines `__wrap_fn1` returning 5;
/// `f.o` defines `fn1`) the program prints `5`, full or thin LTO; without
/// `f.o` it prints `5` too. bald agrees for a native `main.o` and for the
/// wrapper in a separate bitcode file.
///
/// With the weak reference and the wrapper in the same bitcode file bald
/// refuses the link: "undefined symbol: __wrap_fn1"; without `f.o` it
/// links but the wrapper is gone and the program prints `-2`. The
/// wrapper's IR definition is not kept visible to the redirected weak
/// reference: c14abfeda's `bald_link_lto_select::wrapping::optimizer_names`
/// drops `fn1` from the plugin's wrap list because no bitcode file defines
/// it, and nothing else roots the same-module `__wrap_fn1`
/// (crates/bald-link-lto-select/src/wrapping.rs, crates/bald-lto-wrap).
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

/// Severity: runtime. Input: compiler-generated (found while probing the
/// ca4468abb `--as-needed` selection repair; reduced to C: a program that
/// tests for an optional function with a weak declaration and forces it
/// with `-Wl,-u,fn1`, linked `--as-needed` against a library whose
/// definition of it is weak).
///
/// In LLD 23 the program's weak reference binds to `libw.so`'s weak
/// `fn1`, and the `-u` root then makes the reference strong
/// (`Symbol::resolve(Undefined)` keeps the strongest reference binding on
/// the `SharedSymbol`): the used, non-weak shared symbol makes the library
/// needed. `main.o --as-needed -lw -u fn1` writes `NEEDED libw.so`, a
/// strong `fn1` import, and prints `9 1`. Without `-u` neither linker
/// keeps the library; with a strong definition in the library bald agrees.
///
/// bald drops `libw.so` but still writes the strong undefined `fn1` import,
/// so the program does not load: "symbol lookup error: undefined symbol:
/// fn1" (PIE and non-PIE; a `-shared` output loses `NEEDED libw.so` and
/// turns `fn1` weak). ca4468abb removed the `-u` (`StrongReference::Forced`)
/// exception for weak shared definitions in
/// crates/bald-layout-dyn-select/src/selection.rs (`collect_initial_demands`)
/// to repair the `--undefined-glob` case of audit37_lldres, but a `-u` root
/// is a strong reference where a glob match is not.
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

/// Severity: wrong-output. Input: compiler-generated (found by the round-40
/// COMMON/`--exclude-libs` fuzzer, x86_64 LTO seeds 20, 54 and 435; reduced
/// to C: a plugin-host executable that bundles a `-flto` static library,
/// hides it with `--exclude-libs=ALL`, and exports its API with `-E` (or
/// `--export-dynamic-symbol` / `--dynamic-list`) and a version script).
///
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
/// bald models this only for a named version node together with `-E`
/// (`VersionScript::overrides_archive_exclusion` combined with
/// `exports_all` in crates/bald-link-lto/src/lib.rs and
/// crates/bald-lto-symbols order::excluded): with an anonymous node, or
/// with `--export-dynamic-symbol` / `--dynamic-list`, it leaves `g2` out of
/// `.dynsym`, so plugins that look the host API up (or `dlsym`) do not
/// find it. (With `--export-dynamic-symbol` and a DSO referencing the name
/// bald even refuses the link: "non-exported symbol ... is referenced by
/// DSO".) The same predicate decides an excluded bitcode COMMON's owner
/// (`bald_lld_common_owners::exclusions`, seed 593: a `--dynamic-list`ed
/// COMMON from an excluded ThinLTO member stays local in bald, exported as
/// `var1@@VX` by LLD).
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
