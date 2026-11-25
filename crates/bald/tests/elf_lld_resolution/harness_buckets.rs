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
    let dir = std::env::temp_dir().join(format!("bald-audit43-lldharness-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it to `<stem>.o` with
/// `clang -c -O1 -fPIC -fcommon`.
fn compile(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIC", "-fcommon"])
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

fn archive(dir: &Path, name: &str, members: &[&str]) {
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// `lib<stem>.so` built from `source` by the reference LLD.
fn shared(dir: &Path, stem: &str, source: &str) {
    compile(dir, stem, source);
    let reference = reference_lld_path(Flavor::LdLld);
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .arg("-shared")
            .arg("-fuse-ld=lld")
            .arg(format!("--ld-path={}", reference.display()))
            .arg(format!("{stem}.o"))
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        "shared library",
    );
}

/// Link `args` into a PIE with `linker` (through clang) and run it; the
/// error text when the link fails.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let _ = std::fs::remove_file(dir.join(out));
    let link = Command::new("clang")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .arg("-pie")
        .args(args)
        .arg(format!("-Wl,-rpath,{}", dir.display()))
        .arg("-L.")
        .arg("-o")
        .arg(out)
        .output()
        .expect("spawn clang");
    if !link.status.success() {
        return Err(String::from_utf8_lossy(&link.stderr).into_owned());
    }
    let ran = run_ok(&mut Command::new(dir.join(out)), out);
    Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
}

const MAIN_PRINTS_S: &str =
    "#include <stdio.h>\nextern int s[];\nint main(void) { printf(\"%d\\n\", s[0]); return 0; }\n";

/// LLD 23 merges a non-default `foo@v1` into plain `foo` only when the plain
/// symbol is a `Defined` one (`combineVersionedSymbol` takes
/// `dyn_cast_or_null<Defined>(symtab.find("foo"))`); a COMMON is not, so `s`
/// stays the 16-byte common, `s@V1` stays the compatibility object's own 4-byte
/// variable, and `main.o common.o compat.o` prints `0`.
#[test]
fn lld_common_is_not_combined_with_a_non_default_version_of_its_name() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("common-symver");
    compile(&dir, "main", MAIN_PRINTS_S);
    compile(&dir, "common", "__attribute__((common)) int s[4];\nint *common_s(void) { return s; }\n");
    compile(&dir, "compat", "int s_v1[1] = {102};\n__asm__(\".symver s_v1, s@V1\");\n");
    std::fs::write(dir.join("v.map"), "V1 { global: s; local: *; };\n").unwrap();
    let args = ["main.o", "common.o", "compat.o", "-Wl,--version-script=v.map"];
    let expected = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out");
    assert_eq!(expected.as_deref(), Ok("0\n"), "LLD 23 keeps the COMMON separate from s@V1");
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald.out"),
        expected,
        "bald binds references to the COMMON `s` to the non-default definition s@V1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// LLD 23 folds `foo@v1` into plain `foo` when `foo`'s version (from the script) is `v1`,
/// otherwise only when both are the same section and value (`combineVersionedSymbol`).
/// `--exclude-libs` gives the archive's `s` `VER_NDX_LOCAL`, which is not `V1`, and the two
/// definitions are different variables, so nothing is folded: in `main.o liba.a compat.o` and
/// `main.o compat.o liba.a` references to `s` bind to the archive's `s` and the program prints
/// `101`.
#[test]
fn lld_excluded_archive_definition_is_not_combined_with_a_non_default_version_of_its_name() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("excluded-symver");
    compile(&dir, "main", MAIN_PRINTS_S);
    compile(&dir, "a", "int s[1] = {101};\n");
    archive(&dir, "liba.a", &["a.o"]);
    compile(&dir, "compat", "int s_v1[1] = {102};\n__asm__(\".symver s_v1, s@V1\");\n");
    std::fs::write(dir.join("v.map"), "V1 { global: s; local: *; };\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for order in [["liba.a", "compat.o"], ["compat.o", "liba.a"]] {
        let mut args = vec!["main.o"];
        args.extend(order);
        args.extend(["-Wl,--exclude-libs=ALL", "-Wl,--version-script=v.map"]);
        let expected = link_and_run(&dir, &reference, &args, "ref.out");
        assert_eq!(expected.as_deref(), Ok("101\n"), "LLD 23 binds s to the excluded member ({order:?})");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald.out"),
            expected,
            "bald folds the excluded archive definition of s with s@V1 ({order:?})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A hidden or protected undefined reference must be satisfied in the output
/// itself: LLD 23 does not let a shared definition replace it
/// (`Symbol::resolve(SharedSymbol)` only overwrites a default-visibility
/// undefined symbol; a non-default reference arriving after the shared
/// definition turns the name undefined again). So in `main.o libh.a libd.so
/// libs.a` (and `main.o libd.so libh.a libs.a`) `libh.a(h.o)`, extracted for
/// `t`, leaves `s` undefined, `libs.a(s.o)` is extracted for it and the program
/// prints `3 3`.
#[test]
fn lld_shared_definition_does_not_satisfy_a_hidden_reference_so_a_later_archive_member_is_extracted() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("member-hidden");
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nextern int s[];\nint t(void);\n\
         int main(void) { printf(\"%d %d\\n\", t(), s[0]); return 0; }\n",
    );
    compile(&dir, "h", "extern int s[] __attribute__((visibility(\"hidden\")));\nint t(void) { return s[0]; }\n");
    archive(&dir, "libh.a", &["h.o"]);
    shared(&dir, "d", "int s[1] = {5};\n");
    compile(&dir, "s", "int s[1] = {3};\n");
    archive(&dir, "libs.a", &["s.o"]);
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for order in [["libh.a", "libd.so", "libs.a"], ["libd.so", "libh.a", "libs.a"]] {
        let mut args = vec!["main.o"];
        args.extend(order);
        let expected = link_and_run(&dir, &reference, &args, "ref.out");
        assert_eq!(
            expected.as_deref(),
            Ok("3 3\n"),
            "LLD 23 extracts libs.a(s.o) for the hidden reference ({order:?})"
        );
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald.out"),
            expected,
            "bald lets the shared definition satisfy a member's hidden reference ({order:?})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
