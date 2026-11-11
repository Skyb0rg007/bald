#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-43 audit: buckets found by the persistent ld.lld differential
//! resolution harness (bald ld.lld personality against the pinned LLD 23;
//! exhaustive two- and three-slot link lines over native/full-LTO/thin-LTO
//! objects, archive and `--start-lib` members and shared libraries).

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

/// Severity: runtime (the program reads another variable's storage).
/// Input: compiler-generated (round-43 ld.lld harness buckets `BIND s seen
/// by ...: ref=common bald=...:s=v` and `SSIZE s allocated ref=16,4
/// bald=4`, 120 configurations over native, full-LTO and thin-LTO objects,
/// archive members, `-r` and `-shared`; also on aarch64 and riscv64.
/// Reduced to C: a tentative definition `int s[4];` built with `-fcommon`
/// next to a compatibility object that defines `s@V1` with `.symver`, and a
/// version script that puts `s` in `V1`).
///
/// LLD 23 merges a non-default `foo@v1` into plain `foo` only when the
/// plain symbol is a `Defined` one (`combineVersionedSymbol` takes
/// `dyn_cast_or_null<Defined>(symtab.find("foo"))`); a COMMON is not, so
/// `s` stays the 16-byte common, `s@V1` stays the compatibility object's own
/// 4-byte variable, and `main.o common.o compat.o` prints `0`. With a
/// strong initialised `int s[1] = {...}` instead of the common bald and LLD
/// agree (both make `s@V1` canonical).
///
/// bald folds the common into `s@V1` as well: references to `s` read the
/// compatibility variable (`102`), the 16-byte common is gone (only the
/// 4-byte `s` remains in the output) and code that uses `s[1..3]` writes
/// past it. Likely: the LLD fold of a non-default version into its plain
/// twin in crates/bald-resolve-symver (the `lld_duplicates` /
/// `merged_explicit` path), which accepts a `Definition::Common` plain
/// symbol.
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

/// Severity: runtime. Input: compiler-generated (round-43 ld.lld harness
/// bucket `BIND s seen by Lo:s=D: ref=Lo:s=D bald=o:s=v [pie xl]`, pie and
/// `-shared`, also aarch64 and riscv64. Reduced to C: a program that hides
/// a bundled static library with `--exclude-libs=ALL`, also links a
/// compatibility object defining `s@V1` with `.symver`, and uses a version
/// script that lists `s` in `V1`).
///
/// LLD 23 folds `foo@v1` into plain `foo` when `foo`'s version (from the
/// script) is `v1`, otherwise only when both are the same section and value
/// (`combineVersionedSymbol`). `--exclude-libs` gives the archive's `s`
/// `VER_NDX_LOCAL`, which is not `V1`, and the two definitions are different
/// variables, so nothing is folded: in `main.o liba.a compat.o` and
/// `main.o compat.o liba.a` references to `s` bind to the archive's `s` and
/// the program prints `101`. Without `--exclude-libs` bald and LLD agree
/// (the fold applies, `102`).
///
/// bald folds the excluded archive definition into `s@V1` anyway, so `s`
/// reads the compatibility variable (`102`) in both orders, the value an
/// unrelated compatibility symbol carries. Likely: the same fold in crates/bald-resolve-symver,
/// which consults the version script's node for `s` without the
/// `--exclude-libs` localisation (crates/bald-lto-symbols order::excluded /
/// the archive exclusion set).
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

/// Severity: rejection. Input: compiler-generated (round-43 ld.lld harness
/// buckets `REJECT bald reject "hidden symbol `s` isn't defined"` and
/// `"protected symbol `s` isn't defined"`, pie and `-shared`, also aarch64
/// and riscv64. Reduced to C: a static library built with hidden
/// visibility for its internal references, as `-fvisibility=hidden` or
/// `#pragma GCC visibility push(hidden)` headers make them, linked next to a
/// shared library that exports the same name and before the static library
/// that defines it).
///
/// A hidden or protected undefined reference must be satisfied in the
/// output itself: LLD 23 does not let a shared definition replace it
/// (`Symbol::resolve(SharedSymbol)` only overwrites a default-visibility
/// undefined symbol; a non-default reference arriving after the shared
/// definition turns the name undefined again). So in
/// `main.o libh.a libd.so libs.a` (and `main.o libd.so libh.a libs.a`)
/// `libh.a(h.o)`, extracted for `t`, leaves `s` undefined, `libs.a(s.o)` is
/// extracted for it and the program prints `3 3`. bald agrees when the hidden
/// reference comes from a plain object (`h.o` on the command line), or when
/// the definition is a plain object.
///
/// When the hidden (or protected) reference comes from an extracted archive
/// or `--start-lib` member bald does not extract `libs.a(s.o)` and refuses
/// the link: "hidden symbol `s` isn't defined". Likely: the extraction
/// queue's local-reference state (crates/bald-resolve-extract-seeds,
/// `QueueEntry::definition_state` in crates/bald-resolve-extract-queue) is
/// recorded for command-line objects but not for references a member adds
/// once it is loaded.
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
