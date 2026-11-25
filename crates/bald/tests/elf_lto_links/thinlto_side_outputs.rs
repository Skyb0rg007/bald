#![cfg(target_os = "linux")]
//! Round-6 audit of language runtimes and toolchains (C++, Rust, Go, cgo,
//! Objective-C, JNI, Python extensions, sanitizers, GCC and LLVM LTO) linked
//! by bald's GNU and ld.lld personalities, compared with GNU ld 2.44 and
//! LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run(dir: &Path, program: &Path, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", program.display()))
}

fn run_ok(dir: &Path, program: &Path, args: &[&str]) -> Output {
    let out = run(dir, program, args);
    assert!(out.status.success(), "{} {args:?} failed: {}", program.display(), String::from_utf8_lossy(&out.stderr));
    out
}

/// The `*.thinlto.bc` index files in `dir`, sorted.
fn index_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("list scratch dir")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".thinlto.bc") || name.ends_with(".imports"))
        .collect();
    names.sort();
    names
}

/// Severity: wrong-output. Input: compiler-generated (`clang -flto=thin`
/// objects, one pair in a static archive, linked for distributed ThinLTO).
///
/// In a `--thinlto-index-only` link LLD applies
/// `--thinlto-object-suffix-replace=OLD;NEW` to the path of every bitcode
/// input before naming the module, archive members included: the member
/// `member.o` of `libm.a` becomes the module `libm.a(member.native.o at N)`.
/// That name is what the index-only list, the `.imports` lists and the
/// per-module `<module>.thinlto.bc` file carry, so the distributed build
/// predicts the backend outputs by the same suffix rule. bald's ld.lld
/// personality replaces the suffix of plain objects (`main.native.o`) but
/// keeps `libm.a(member.o at N)` for archive members, so the index list,
/// the imports of `main.native.o` and the member's index file name all differ
/// from LLD's and the build system's backend step looks for files that were
/// never written. Found driving a distributed-ThinLTO style build
/// (`clang -flto=thin`, `llvm-ar`, `-Wl,--thinlto-index-only`) through both
/// linkers; the GNU personality with LLVMgold names members as ld.bfd does.
#[test]
fn lld_thinlto_index_only_suffix_replace_renames_archive_members() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar not found");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let scratch = tempfile::tempdir().expect("temp dir");
    let dir = scratch.path();
    std::fs::write(dir.join("main.c"), "int member(int);\nint main(int c, char **v) { return member(c); }\n")
        .expect("write main.c");
    std::fs::write(dir.join("member.c"), "int member(int x) { return x - 1; }\n").expect("write member.c");
    run_ok(dir, Path::new("clang"), &["-O2", "-flto=thin", "-c", "main.c", "member.c"]);
    run_ok(dir, Path::new("llvm-ar"), &["rcs", "libm.a", "member.o"]);
    let bald = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).expect("symlink bald as ld.lld");

    let mut results = Vec::new();
    for linker in [&reference, &bald] {
        for name in index_files(dir) {
            std::fs::remove_file(dir.join(name)).expect("remove previous index");
        }
        run_ok(
            dir,
            linker,
            &[
                "-e",
                "main",
                "--thinlto-index-only=list.txt",
                "--thinlto-emit-imports-files",
                "--thinlto-object-suffix-replace=.o;.native.o",
                "main.o",
                "libm.a",
                "-o",
                "out",
            ],
        );
        let list = std::fs::read_to_string(dir.join("list.txt")).expect("read index-only list");
        let imports = std::fs::read_to_string(dir.join("main.native.o.imports")).unwrap_or_default();
        results.push((list, imports, index_files(dir)));
    }
    let (reference_result, bald_result) = (&results[0], &results[1]);
    assert!(
        reference_result.0.contains("libm.a(member.native.o at "),
        "reference LLD did not rename the member: {}",
        reference_result.0
    );
    assert_eq!(bald_result.0, reference_result.0, "index-only object list differs from LLD 23");
    assert_eq!(bald_result.1, reference_result.1, "main.native.o.imports differs from LLD 23");
    assert_eq!(bald_result.2, reference_result.2, "per-module index/imports file names differ from LLD 23");
}

/// Severity: wrong-output. Input: compiler-generated (`clang -flto=thin`
/// objects, two same-named members of one static archive).
///
/// LLD names the per-module files of `--lto-emit-asm` and `--save-temps`
/// `<out>.lto.<module>.s`/`.o` from the module's stem, except that for an
/// archive member, whose module is `lib.a(util.o at N)`, it uses the whole
/// identifier (`out.lto.lib.a(util.o at 86).s`), which keeps members apart.
/// bald's `bald-llvm-lto-types::temporary_path` takes `Path::file_stem` of
/// every module, which for a member cuts at the last dot inside the
/// parentheses: both `lib.a(util.o at 86)` and `lib.a(util.o at 2426)` become
/// `out.lto.lib.a(util.s`, so one member's assembly overwrites the other's and
/// neither carries LLD's name. An incomplete repair of the round-5
/// `--save-temps` naming finding (audit5_lld), which covered plain objects
/// only. Found with an archive built from two directories' `util.o`
/// (`llvm-ar rcs lib.a x/util.o y/util.o`), the usual shape of a project's
/// convenience library.
#[test]
fn lld_lto_emit_asm_names_archive_member_modules_like_lld() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar not found");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let scratch = tempfile::tempdir().expect("temp dir");
    let dir = scratch.path();
    for (sub, body) in [("x", "int fx(void) { return 1; }\n"), ("y", "int fy(void) { return 2; }\n")] {
        std::fs::create_dir(dir.join(sub)).expect("mkdir");
        std::fs::write(dir.join(sub).join("util.c"), body).expect("write util.c");
        let source = format!("{sub}/util.c");
        let object = format!("{sub}/util.o");
        run_ok(dir, Path::new("clang"), &["-O2", "-flto=thin", "-c", &source, "-o", &object]);
    }
    std::fs::write(dir.join("m.c"), "int fx(void), fy(void);\nint main(void) { return fx() + fy() - 3; }\n")
        .expect("write m.c");
    run_ok(dir, Path::new("clang"), &["-O2", "-flto=thin", "-c", "m.c"]);
    run_ok(dir, Path::new("llvm-ar"), &["rcs", "lib.a", "x/util.o", "y/util.o"]);
    let bald = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).expect("symlink bald as ld.lld");

    let mut results = Vec::new();
    for (linker, output) in [(&reference, "ref"), (&bald, "bald")] {
        run_ok(dir, linker, &["-e", "main", "--lto-emit-asm", "m.o", "lib.a", "-o", output]);
        let prefix = format!("{output}.lto.");
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("list scratch dir")
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter_map(|name| name.strip_prefix(&prefix).map(str::to_owned))
            .collect();
        names.sort();
        results.push(names);
    }
    assert!(
        results[0].iter().any(|name| name.starts_with("lib.a(util.o at ")),
        "reference LLD did not name member modules as expected: {:?}",
        results[0]
    );
    assert_eq!(results[1], results[0], "per-module --lto-emit-asm files differ from LLD 23");
}

#[test]
fn lld_thinlto_empty_old_suffix_renames_each_object_once() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar not found");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: no reference ld.lld");
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path();
    std::fs::write(dir.join("main.c"), "int member(void); int main(void) { return member(); }\n").unwrap();
    std::fs::write(dir.join("member.c"), "int member(void) { return 42; }\n").unwrap();
    std::fs::write(dir.join("unused.c"), "int unused(void) { return 17; }\n").unwrap();
    run_ok(dir, Path::new("clang"), &["-O1", "-flto=thin", "-c", "main.c", "member.c", "unused.c"]);
    run_ok(dir, Path::new("llvm-ar"), &["rcs", "libm.a", "member.o", "unused.o"]);
    let bald = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).unwrap();
    let mut results = Vec::new();
    for linker in [&reference, &bald] {
        for name in index_files(dir) {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        run_ok(
            dir,
            linker,
            &[
                "-e",
                "main",
                "--thinlto-index-only=list.txt",
                "--thinlto-emit-imports-files",
                "--thinlto-object-suffix-replace=;.native",
                "main.o",
                "libm.a",
                "-o",
                "out",
            ],
        );
        results.push((
            std::fs::read_to_string(dir.join("list.txt")).unwrap(),
            std::fs::read_to_string(dir.join("main.o.native.imports")).unwrap_or_default(),
            index_files(dir),
        ));
    }
    assert!(results[0].0.starts_with("main.o.native\nlibm.a(member.o.native at "));
    assert_eq!(results[1], results[0], "empty OLD suffix differs from LLD 23");
}
