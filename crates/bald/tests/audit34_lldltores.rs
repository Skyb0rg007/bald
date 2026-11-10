#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 34, round 18 (LLDLTORES): clang `-flto` (full and thin) programs
//! linked by bald in the ld.lld personality, compared at run time with the
//! pinned LLD 23 (random multi-unit generator; see docs/audit34/LLDLTORES.md).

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
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldltores-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O2 -fPIE`
/// plus `flags`.
fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O2", "-fPIE"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// Build `lib<stem>.so` from `source` with the reference LLD.
fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O2", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

/// Link with clang through `linker` and run the result: `Ok(stdout)` or
/// `Err(link diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let _ = std::fs::remove_file(dir.join(out));
    let linked = Command::new("clang")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .args(args)
        .arg("-Wl,-rpath,$ORIGIN")
        .arg("-o")
        .arg(out)
        .output()
        .expect("spawn clang");
    if !linked.status.success() {
        return Err(String::from_utf8_lossy(&linked.stderr).into_owned());
    }
    let ran = run_ok(&mut Command::new(dir.join(out)), out);
    Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
}

/// Severity: runtime. Input: compiler-generated (round-18 LLDLTORES
/// generator, x86_64 seed 1826: an `-flto` archive member with a COMMON,
/// a later `-flto` object with a larger COMMON of the same name, a shared
/// library with an initialized definition, `--exclude-libs=ALL`; reduced to
/// C. Native objects behave the same).
///
/// LLD 23 hides (does not export) a COMMON symbol whose first COMMON came
/// from an excluded archive member: its `CommonSymbol` keeps the file that
/// first defined it when a later, larger COMMON only grows the size, and
/// `excludeLibs` tests `sym->file == file`. So for `libd.so m.o libA.a i.o
/// --exclude-libs=ALL` (`libA.a(a.o)`: `long s0[1]` COMMON, extracted for
/// `aget`; `i.o`: `long s0[2]` COMMON) the executable's `s0` is not in
/// `.dynsym`, `libd.so` keeps its own `s0 = 7000` and the program prints
/// `7000 0 0`. When `i.o` comes first (`libd.so m.o i.o libA.a`) the
/// symbol is exported, also when the archive's COMMON is the larger one, and
/// the program prints `0 0 0`. LLD 18 agrees in all these links.
///
/// bald decides by the owner of the largest COMMON instead: it exports `s0`
/// in the first link (`libd.so` reads the executable's zero: `0 0 0`) and
/// hides it when the archive's COMMON is larger in the second (`7000 0 0`),
/// for native and bitcode inputs alike; with equal sizes, a native object
/// first and a bitcode member it also hides `s0` (`7000 0 0`; seed 60299,
/// where the library only references `s0`, is refused: "non-exported
/// symbol 's0' in 'n1.o' is referenced by DSO 'libd.so'"). Likely: `hide_excluded` in
/// crates/bald-elf-common-policy/src/lib.rs (the `common_owners` test uses
/// `bald_layout_common_storage::owners`, the largest-COMMON owner, where LLD
/// keeps the first COMMON's file).
#[test]
fn lld_exclude_libs_follows_the_first_common_not_the_largest() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("exclude-common");
    shared(&dir, "d", "long s0[4] = {7000};\nlong dget(void) { return s0[0]; }\n");
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong dget(void), aget(void), iget(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", dget(), aget(), iget()); return 0; }\n",
        &[],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    // (archive COMMON size, object COMMON size, archive first, LLD output)
    let cases = [(1, 2, true, "7000 0 0\n"), (4, 1, false, "0 0 0\n"), (4, 4, false, "0 0 0\n")];
    // (archive member flags, object flags)
    let builds: [(&[&str], &[&str]); 4] =
        [(&["-flto"], &["-flto"]), (&["-flto=thin"], &["-flto=thin"]), (&[], &[]), (&["-flto"], &[])];
    for (member_flags, object_flags) in builds {
        for (archive_size, object_size, archive_first, want) in cases {
            compile(
                &dir,
                "a",
                &format!("__attribute__((common)) long s0[{archive_size}];\nlong aget(void) {{ return s0[0]; }}\n"),
                member_flags,
            );
            compile(
                &dir,
                "i",
                &format!("__attribute__((common)) long s0[{object_size}];\nlong iget(void) {{ return s0[0]; }}\n"),
                object_flags,
            );
            archive(&dir, "libA.a", &["a.o"]);
            let order: [&str; 2] = if archive_first { ["libA.a", "i.o"] } else { ["i.o", "libA.a"] };
            let args = ["-no-pie", "libd.so", "m.o", order[0], order[1], "-Wl,--exclude-libs=ALL"];
            let what = format!(
                "{member_flags:?}/{object_flags:?} archive s0[{archive_size}] object s0[{object_size}] order {order:?}"
            );
            let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
            assert_eq!(expected, want, "LLD 23 ({what})");
            assert_eq!(
                link_and_run(&dir, &bald, &args, "bald"),
                Ok(expected),
                "bald must export s0 exactly when the first COMMON is outside the excluded archive ({what})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (round-18 LLDLTORES
/// generator, x86_64 seed 3065 and aarch64 seed 5326: an `-flto` object
/// with a weak hidden reference, a shared library that defines the name, a
/// native archive member with a strong reference and an `-flto` member with
/// the definition; reduced to C. Native and bitcode references behave the
/// same).
///
/// LLD 23 never lets a shared definition satisfy a symbol that has
/// non-default visibility: `libd.so i1.o m.o an.o liba1.a` with
/// `i1.o: extern long s0[] __attribute__((weak, visibility("hidden")))`,
/// `an.o` strongly referencing `s0` and `liba1.a(ai.o)` defining
/// `long s0[4] = {55}` extracts `ai.o` for the strong reference that
/// follows the hidden one, and the program prints `7000 56 57` (`libd.so`
/// keeps its own `s0`). The same holds with `i1.o` before `libd.so`, with
/// the definition in a `--start-lib` group, with the strong reference
/// before the weak hidden one (`m.o an.o i1.o libd.so liba1.a`; seed 60609,
/// a `-shared` link), and for COMMON, weak and
/// protected definitions in the member; with a strong hidden reference in
/// `i1.o`, or with `ai.o` as a plain object, bald agrees.
///
/// With the weak hidden reference bald does not extract `ai.o` and refuses
/// the link: "hidden symbol `s0` isn't defined". This differs from the
/// round-36 findings in crates/bald/tests/audit36_lldres.rs (a strong hidden
/// bitcode reference, and a hidden reference read after the archive):
/// here the hidden reference is weak and the strong one is default.
/// Likely: the archive demand for a weakly referenced name in
/// crates/bald-resolve-extract-seeds/src/lib.rs (a weak non-default
/// reference cancels the shared definition but leaves no strong demand, and
/// the later default-visibility strong reference is treated as satisfied by
/// the library).
#[test]
fn lld_weak_hidden_reference_lets_a_later_strong_reference_extract_past_a_shared_definition() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("weak-hidden");
    shared(&dir, "d", "long s0[4] = {7000};\nlong dget(void) { return s0[0]; }\n");
    compile(&dir, "an", "extern long s0[];\nlong anget(void) { return s0[0] + 2; }\n", &[]);
    compile(&dir, "ai", "long s0[4] = {55};\n", &["-flto"]);
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong dget(void), iget(void), anget(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", dget(), iget(), anget()); return 0; }\n",
        &[],
    );
    archive(&dir, "liba1.a", &["ai.o"]);
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for lto in [&["-flto"][..], &["-flto=thin"], &[]] {
        compile(
            &dir,
            "i1",
            "extern long s0[] __attribute__((weak, visibility(\"hidden\")));\n\
             long iget(void) { return s0 ? s0[0] + 1 : -1; }\n",
            lto,
        );
        for args in [
            &["-pie", "libd.so", "i1.o", "m.o", "an.o", "liba1.a"][..],
            &["-pie", "i1.o", "libd.so", "m.o", "an.o", "liba1.a"],
            &["-pie", "i1.o", "libd.so", "m.o", "-Wl,--start-lib", "ai.o", "-Wl,--end-lib", "an.o"],
            &["-pie", "m.o", "an.o", "i1.o", "libd.so", "liba1.a"],
        ] {
            let expected = link_and_run(&dir, &reference, args, "ref").expect("LLD 23 links");
            assert_eq!(expected, "7000 56 57\n", "LLD 23 ({lto:?} {args:?})");
            assert_eq!(
                link_and_run(&dir, &bald, args, "bald"),
                Ok(expected),
                "the strong reference after the weak hidden one must extract ai.o ({lto:?} {args:?})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
