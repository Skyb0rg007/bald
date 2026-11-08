#![cfg(target_os = "linux")]
//! Round-34 audit of LTO and static symbol resolution in ELF (GNU and
//! ld.lld personalities), against GNU ld 2.44 (with GCC's `liblto_plugin`)
//! and LLD. Found with a random generator of objects carrying weak, strong,
//! COMMON and undefined symbols spread over objects, archives, groups,
//! `--whole-archive` and shared libraries, compared by program output.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"))
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and `ref/ld`
/// (GNU ld 2.44) for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-lto-{name}-{}", std::process::id()));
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

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let status = Command::new("gcc-ar").arg("rcs").arg(name).args(members).current_dir(dir).status().unwrap();
    assert!(status.success(), "gcc-ar {name}");
}

/// Link with `gcc -B<dir>/<linker>` and run the program; returns the link
/// output and, when it linked, the program's exit status.
fn gcc_link_run(dir: &Path, linker: &str, args: &[&str]) -> (Output, Option<i32>) {
    let exe = format!("{linker}.out");
    let link = Command::new("gcc")
        .arg(format!("-B{}", dir.join(linker).display()))
        .args(args)
        .args(["-o", &exe])
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    if !link.status.success() {
        return (link, None);
    }
    let code = Command::new(dir.join(&exe)).status().unwrap().code();
    (link, code)
}

/// Severity: wrong-output (and wrong rejection). Input: compiler-generated
/// (`gcc -fcommon` native object with a COMMON `s3` and a weak `s0`, then a
/// `gcc -flto` archive member with a weak definition of `s3` and a strong
/// one of `s0`; round-34 resolution fuzzer, GNU LTO seed 1003, reduced).
///
/// GNU ld (`elf_link_add_archive_symbols`) extracts an archive member for a
/// COMMON only if `elf_link_is_defined_archive_symbol` finds a global,
/// non-weak, non-common data definition of the name. For a GCC IR member
/// that check asks the plugin to claim the file, so the plugin sees the
/// member, but a weak definition fails the check and the member is never
/// added to the link: its symbols do not enter ld's table (no `-y`
/// "definition" line, no map entry) and its strong `s0` neither replaces
/// the object's weak `s0` nor clashes with a strong one. GNU ld 2.44 exits
/// 7 (`s3` = 0 + the object's `s0` = 7). bald's GNU personality treats any
/// plugin IR definition as a COMMON upgrade (F1442) and loads the member
/// for real: its strong `s0 = 1` overrides the weak `s0` (exit 1), and with
/// a strong `s0` in the object bald refuses "duplicate symbol: s0" where
/// GNU ld links (exit 7).
/// Offending: crates/bald-resolve-lazy-table/src/lib.rs (`real || ...
/// PLUGIN_IR_DEFINITION`: weak/common IR definitions are upgrades) /
/// crates/bald-resolve-extract-seeds/src/lib.rs (`upgrade_common`).
#[test]
fn gnu_gcc_ir_member_with_weak_definition_of_a_common_is_not_loaded() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("common-probe");
    if !cc(&dir, "w", &["-flto"], "__attribute__((weak)) int s3 = 4;\nint s0 = 1;\n")
        || !cc(
            &dir,
            "weak",
            &["-fcommon"],
            "int s3;\n__attribute__((weak)) int s0 = 7;\nint main(void) { return s3 + s0; }\n",
        )
        || !cc(&dir, "strong", &["-fcommon"], "int s3;\nint s0 = 7;\nint main(void) { return s3 + s0; }\n")
    {
        eprintln!("skipping: gcc -flto unavailable");
        return;
    }
    archive(&dir, "lw.a", &["w.o"]);
    for main in ["weak.o", "strong.o"] {
        let args = ["-O1", "-flto", main, "lw.a"];
        let (reference, ref_code) = gcc_link_run(&dir, "ref", &args);
        assert_eq!(ref_code, Some(7), "GNU ld 2.44 ({main}): {}", String::from_utf8_lossy(&reference.stderr));
        let (bald, bald_code) = gcc_link_run(&dir, "bald", &args);
        assert_eq!(bald_code, Some(7), "bald ({main}): {}", String::from_utf8_lossy(&bald.stderr));
    }
    // A real initialized data definition still upgrades COMMON and brings
    // the whole member in. Its strong s0 must replace the native weak one.
    assert!(cc(&dir, "data", &["-flto"], "int s3 = 4; int s0 = 1;\n"));
    archive(&dir, "ld.a", &["data.o"]);
    let args = ["-O1", "-flto", "weak.o", "ld.a"];
    for linker in ["ref", "bald"] {
        let (output, code) = gcc_link_run(&dir, linker, &args);
        assert_eq!(code, Some(5), "{linker}: {}", String::from_utf8_lossy(&output.stderr));
    }
    // A strong undefined reference extracts a weak-data member normally.
    assert!(cc(
        &dir,
        "needed",
        &["-flto"],
        "__attribute__((weak)) int s3 = 4; int s0 = 1; int need(void) { return 3; }\n"
    ));
    assert!(cc(
        &dir,
        "caller",
        &["-fcommon"],
        "int s3; __attribute__((weak)) int s0 = 7; int need(void); int main(void) { return s3 + s0 + need(); }\n"
    ));
    archive(&dir, "ln.a", &["needed.o"]);
    let args = ["-O1", "-flto", "caller.o", "ln.a"];
    for linker in ["ref", "bald"] {
        let (output, code) = gcc_link_run(&dir, linker, &args);
        assert_eq!(code, Some(4), "{linker}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.env("BALD_CACHE", "0").output().expect("spawn tool");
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

fn clang_available() -> bool {
    Command::new("clang").arg("--version").output().is_ok_and(|out| out.status.success())
}

/// Compile C `source` to `<stem>.o` (or, with `-shared` in `flags`, to the
/// named output) with clang.
fn clang(dir: &Path, stem: &str, source: &str, flags: &[&str], out: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC"])
            .args(flags)
            .arg(format!("{stem}.c"))
            .arg("-o")
            .arg(out),
        stem,
    );
}

/// The `.dynsym` names of `exe` (`nm -D`, name column only).
fn dynsym_names(dir: &Path, exe: &str) -> Vec<String> {
    let out = run_ok(Command::new("nm").current_dir(dir).args(["-D", exe]), "nm -D");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .map(str::to_owned)
        .collect()
}

/// Severity: wrong-output (low: `.dynsym` content). Input: hand-written
/// (`--undefined-glob` naming a function that only an `--as-needed` shared
/// library defines).
///
/// LLD's `handleUndefinedGlob` calls `handleUndefined` for every matching
/// symbol, which sets `isUsedInRegularObj` before it checks for a lazy
/// symbol; a matching shared-library symbol is therefore kept and imported:
/// LLD 23 (and 18) list `U qq_fn` in `.dynsym` and add `NEEDED libq.so`.
/// bald's ld.lld personality makes the library needed
/// (`force_glob_providers`) but never imports the symbol, so `qq_fn` is
/// missing from `.dynsym` (and from `dlsym(RTLD_DEFAULT)`-style lookups of
/// the executable's own imports).
/// Offending: crates/bald-dso-selection-policy (`force_glob_providers` only
/// marks the provider used) / crates/bald-layout-dyn-select/src/selection.rs.
#[test]
fn lld_undefined_glob_imports_a_matching_shared_library_symbol() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !clang_available() || !lld.is_file() {
        eprintln!("skipping: clang or the pinned ld.lld missing");
        return;
    }
    let dir = std::env::temp_dir().join(format!("bald-audit34-lto-glob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    clang(
        &dir,
        "q",
        "int qq_fn(void) { return 1; }\n__attribute__((weak)) int qq_weak(void) { return 2; }\nint qq_data = 3;\n",
        &["-shared"],
        "libq.so",
    );
    clang(&dir, "m", "int main(void) { return 0; }\n", &["-c"], "m.o");
    let bald = bald_lld(&dir);
    for (gc, referenced) in [(false, false), (true, false), (true, true)] {
        let source = if referenced {
            "int qq_fn(void); int qq_weak(void); int main(void) { return qq_fn() + qq_weak(); }\n"
        } else {
            "int main(void) { return 0; }\n"
        };
        clang(&dir, "m", source, &["-c"], "m.o");
        let mut reference_bindings = None;
        for (linker, exe) in [(lld.as_path(), "ref.out"), (bald.as_path(), "bald.out")] {
            let mut command = Command::new("clang");
            command.current_dir(&dir).arg("-fuse-ld=lld").arg(format!("--ld-path={}", linker.display())).args([
                "-pie",
                "m.o",
                "-L.",
                "-Wl,--as-needed",
                "-lq",
                "-Wl,--undefined-glob=qq_*",
                "-o",
                exe,
            ]);
            if gc {
                command.arg("-Wl,--gc-sections");
            }
            run_ok(&mut command, exe);
            let names = dynsym_names(&dir, exe);
            for symbol in ["qq_fn", "qq_weak", "qq_data"] {
                assert_eq!(
                    names.iter().any(|name| name == symbol),
                    !gc || referenced && symbol != "qq_data",
                    "{exe}, gc={gc}: {symbol}: {names:?}"
                );
            }
            let symbols =
                run_ok(Command::new("readelf").current_dir(&dir).args(["--dyn-syms", "-W", exe]), "readelf --dyn-syms");
            let text = String::from_utf8(symbols.stdout).unwrap();
            let mut bindings: Vec<_> = text
                .lines()
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    (fields.len() >= 8 && fields[7].starts_with("qq_"))
                        .then(|| (fields[7].to_owned(), fields[3].to_owned(), fields[4].to_owned()))
                })
                .collect();
            bindings.sort();
            if let Some(expected) = &reference_bindings {
                assert_eq!(&bindings, expected, "{exe}: gc={gc}, referenced={referenced}");
            } else {
                reference_bindings = Some(bindings);
            }
            let needed = run_ok(Command::new("readelf").current_dir(&dir).args(["-d", exe]), "readelf -d");
            assert_eq!(
                String::from_utf8_lossy(&needed.stdout).contains("libq.so"),
                !gc || referenced,
                "{exe}: gc={gc}, referenced={referenced}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Files `linker` leaves in a fresh directory after `-shared a.o b.o -o o`
/// plus `extra`, other than the inputs and `o`; `a.o`/`b.o` are written
/// from `sources` with `clang -flto=<mode>`.
fn lto_side_files(linker: &Path, dir: &Path, mode: &str, extra: &[&str]) -> Vec<String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    for (stem, source) in
        [("a", "int b(void);\nint a(void) { return b() + 1; }\n"), ("b", "int b(void) { return 2; }\n")]
    {
        clang(dir, stem, source, &[&format!("-flto={mode}"), "-c"], &format!("{stem}.o"));
    }
    run_ok(Command::new(linker).current_dir(dir).args(["-shared", "a.o", "b.o", "-o", "o"]).args(extra), "link");
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !matches!(name.as_str(), "a.o" | "b.o" | "o" | "a.c" | "b.c" | "ld.lld"))
        .collect();
    files.sort();
    files
}

/// Severity: wrong-output (low: side outputs). Input: hand-written
/// (`ld.lld --save-temps=resolution` / `--save-temps=prelink` on two full-LTO
/// bitcode files).
///
/// LLD's `--save-temps=<stage>` saves only the named stages (LLVM's
/// `Config::addSaveTemps(path, ..., SaveTempsArgs)`; `prelink` is LLD's own
/// native `o.lto.o`): LLD 23 leaves only `o.resolution.txt` for
/// `resolution`, only `o.0.4.opt.bc` for `opt` and only `o.lto.o` for
/// `prelink`. bald validates the stage name and then sets the plain
/// `save_temps` flag, so every stage (`o.0.0.preopt.bc` ... `o.lto.o`,
/// `o.resolution.txt`) is written for any selector.
/// Offending: crates/bald-args-parse-b/src/layout.rs (`--save-temps=` arm
/// drops `stage`).
#[test]
fn lld_save_temps_stage_selector_limits_the_saved_stages() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !clang_available() || !lld.is_file() {
        eprintln!("skipping: clang or the pinned ld.lld missing");
        return;
    }
    let root = std::env::temp_dir().join(format!("bald-audit34-lto-stages-{}", std::process::id()));
    let bald_dir = root.join("bald");
    std::fs::create_dir_all(&bald_dir).unwrap();
    let bald = bald_lld(&bald_dir);
    for (stage, expected) in [("resolution", "o.resolution.txt"), ("opt", "o.0.4.opt.bc"), ("prelink", "o.lto.o")] {
        let flag = format!("--save-temps={stage}");
        let reference = lto_side_files(&lld, &root.join("ref"), "full", &[&flag]);
        assert_eq!(reference, [expected], "LLD {flag}");
        let ours = lto_side_files(&bald, &root.join("out"), "full", &[&flag]);
        let ours: Vec<_> = ours.into_iter().filter(|name| !name.contains("bald-cache")).collect();
        assert_eq!(ours, reference, "bald {flag}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Severity: wrong-output (low: stray side outputs). Input: hand-written
/// (`ld.lld --save-temps` on two ThinLTO bitcode files, and on full LTO with
/// `--lto-partitions=2`).
///
/// LLD 23 (and 18) save the full-LTO partitions as `o.lto.o` and
/// `o.lto.1.o` and nothing per ThinLTO task. bald, which forwards
/// `save-temps` to the LLVM gold plugin, additionally leaves the plugin's
/// own task objects `o.lto.o1`, `o.lto.o2` (names LLD never writes) beside
/// the output.
/// Offending: crates/bald-link-lto-plugin/src/lib.rs (`save-temps` pushed
/// for the ld.lld personality) / crates/bald-llvm-lto-adapter.
#[test]
fn lld_save_temps_writes_no_gold_named_task_objects() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !clang_available() || !lld.is_file() {
        eprintln!("skipping: clang or the pinned ld.lld missing");
        return;
    }
    let root = std::env::temp_dir().join(format!("bald-audit34-lto-tasks-{}", std::process::id()));
    let bald_dir = root.join("bald");
    std::fs::create_dir_all(&bald_dir).unwrap();
    let bald = bald_lld(&bald_dir);
    for (mode, extra) in [("thin", &["--save-temps"][..]), ("full", &["--save-temps", "--lto-partitions=2"][..])] {
        let reference = lto_side_files(&lld, &root.join("ref"), mode, extra);
        assert!(
            !reference.iter().any(|name| name.starts_with("o.lto.o") && name != "o.lto.o"),
            "LLD {mode}: {reference:?}"
        );
        let ours = lto_side_files(&bald, &root.join("out"), mode, extra);
        let stray: Vec<_> = ours.iter().filter(|name| name.starts_with("o.lto.o") && *name != "o.lto.o").collect();
        assert!(stray.is_empty(), "bald {mode} {extra:?} leaves {stray:?} (LLD: {reference:?})");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Assemble `source` into `dir/<stem>.o` with the host `as`.
fn assemble(dir: &Path, stem: &str, source: &str) {
    std::fs::write(dir.join(format!("{stem}.s")), source).unwrap();
    run_ok(Command::new("as").current_dir(dir).arg(format!("{stem}.s")).arg("-o").arg(format!("{stem}.o")), stem);
}

/// The defined GLOBAL names of `.symtab` (not `.dynsym`), sorted.
fn symtab_globals(dir: &Path, file: &str) -> Vec<String> {
    let out = run_ok(Command::new("readelf").current_dir(dir).args(["-sW", file]), "readelf -s");
    let text = String::from_utf8_lossy(&out.stdout);
    let symtab = text.split("Symbol table '.symtab'").nth(1).unwrap_or("");
    let mut names: Vec<String> = symtab
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[4] == "GLOBAL" && fields[6] != "UND").then(|| fields[7].to_owned())
        })
        .collect();
    names.sort();
    names
}

/// Severity: wrong-output (low: `.symtab`). Input: hand-written (`m.o`
/// calls `foo`; `f.o` defines `foo_impl` with `.symver foo_impl, foo@@V1`;
/// `-shared --version-script` with `V1 { global: *; };`).
///
/// A plain-name reference binds to the default-version definition `foo@@V1`
/// and both linkers write that one global once: LLD 23 lists `.symtab`
/// globals `_start foo foo_impl`, GNU ld 2.44 `foo@@V1` with no plain `foo`. bald writes
/// the referencing plain symbol as a second defined global: `foo` twice in
/// the ld.lld personality, an extra `foo` beside `foo@@V1` in the GNU
/// personality. Without `m.o`'s reference bald matches both.
/// Offending: the plain/default-version twin folding for `.symtab`
/// (crates/bald-resolve-symver, the version-twin merge after resolution).
#[test]
fn plain_reference_to_a_default_version_definition_is_one_symtab_global() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() || !gnu_ld().is_file() {
        eprintln!("skipping: the pinned ld.lld or GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("symver-symtab");
    assemble(&dir, "m", ".globl _start\n_start: call foo\n");
    assemble(&dir, "f", ".globl foo_impl\nfoo_impl: ret\n.symver foo_impl, foo@@V1\n");
    std::fs::write(dir.join("v.map"), "V1 { global: *; };\n").unwrap();
    let bald_lld = bald_lld(&dir);
    let link = |linker: &Path, out: &str| {
        run_ok(
            Command::new(linker).current_dir(&dir).args(["-shared", "m.o", "f.o", "--version-script=v.map", "-o", out]),
            out,
        );
        symtab_globals(&dir, out)
    };
    let lld_names = link(&lld, "lld.so");
    assert_eq!(lld_names.iter().filter(|name| *name == "foo").count(), 1, "LLD: {lld_names:?}");
    let ours = link(&bald_lld, "bald-lld.so");
    assert_eq!(ours, lld_names, "bald ld.lld personality");
    let gnu_names = link(&gnu_ld(), "gnu.so");
    assert!(!gnu_names.iter().any(|name| name == "foo"), "GNU ld: {gnu_names:?}");
    let ours = link(&dir.join("bald/ld"), "bald-gnu.so");
    assert_eq!(ours, gnu_names, "bald GNU personality");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `.dynsym` names (with versions) of `file` defining `prefix*`.
fn dynsym_versions(dir: &Path, file: &str, prefix: &str) -> Vec<String> {
    let out = run_ok(Command::new("readelf").current_dir(dir).args(["--dyn-syms", "-W", file]), "readelf --dyn-syms");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[6] != "UND" && fields[7].starts_with(prefix)).then(|| fields[7].to_owned())
        })
        .collect();
    names.sort();
    names
}

/// Severity: wrong-output (exported symbol version). Input: hand-written
/// (`p.o` defines plain `foo`; `x.a(x.o)` defines `foo_1` with
/// `.symver foo_1, foo@@V1` and is never extracted; `-shared` with
/// `V1 { }; V2 { global: *; } V1;`; round-34 symbol-version fuzzer, lld
/// seeds 0, 56 and 120, reduced).
///
/// LLD's `SymbolTable::insert` keys `foo@@V1` under its stem `foo` and, when
/// the stem is already present (or arrives later), renames the one `foo`
/// symbol to `foo@@V1` (`sym->setName(name)`); it does so for every symbol
/// table entry, including the lazy ones of an archive member that is never
/// extracted. The plain definition from `p.o` then carries the `@@V1`
/// suffix and `parseSymbolVersion` gives it version V1 ahead of the version
/// script: LLD 23 (and 18) export `foo@@V1`, in either input order. The same
/// rename lets an undefined `foo@V1` resolve to a plain `foo` (seed 56).
/// bald's ld.lld personality ignores the unextracted member's spelling and
/// exports `foo@@V2` from the version script.
/// Offending: crates/bald-resolve-symver (plain/default-version folding
/// considers only loaded definitions).
#[test]
fn lld_lazy_default_version_spelling_versions_the_plain_definition() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: the pinned ld.lld missing");
        return;
    }
    let dir = scratch("lazy-symver");
    assemble(&dir, "p", ".text\n.globl foo\n.type foo,@function\nfoo: ret\n");
    assemble(&dir, "x", ".text\n.globl foo_1\n.type foo_1,@function\nfoo_1: ret\n.symver foo_1, foo@@V1\n");
    run_ok(Command::new("ar").current_dir(&dir).args(["rc", "x.a", "x.o"]), "ar");
    std::fs::write(dir.join("v.map"), "V1 { };\nV2 { global: *; } V1;\n").unwrap();
    let bald = bald_lld(&dir);
    for inputs in [["p.o", "x.a"], ["x.a", "p.o"]] {
        let mut found = Vec::new();
        for (linker, out) in [(lld.as_path(), "lld.so"), (bald.as_path(), "bald.so")] {
            run_ok(
                Command::new(linker)
                    .current_dir(&dir)
                    .args(["-shared", "--version-script=v.map"])
                    .args(inputs)
                    .args(["-o", out]),
                out,
            );
            found.push(dynsym_versions(&dir, out, "foo"));
        }
        assert_eq!(found[0], ["foo@@V1"], "LLD {inputs:?}");
        assert_eq!(found[1], found[0], "bald {inputs:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: hand-written (one object defining a plain
/// `bar` and `bi` with `.symver bi, bar@@V2`; `-shared` with
/// `V1 { global: *; }; V2 { } V1;`; round-34 symbol-version fuzzer, lld
/// seed 115, reduced).
///
/// In LLD both definitions land on the one symbol `bar`, and LLD reports a
/// duplicate only when the prevailing definition comes from another file
/// (`ObjFile::postParse` skips symbols whose `file == this`): LLD 23 (and
/// 18) link, the first definition (plain `bar`) prevails and is exported as
/// `bar@@V2`. With the two definitions in separate objects LLD reports the
/// duplicate, and so does bald. bald's ld.lld personality also refuses the
/// single-object case: "duplicate symbol: bar@@V2 defined in both d2.o and
/// d2.o".
/// Offending: crates/bald-resolve-symver (default-version merge reports any
/// strong pair, without LLD's same-file exemption).
#[test]
fn lld_plain_and_default_version_definitions_in_one_object_are_not_duplicates() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: the pinned ld.lld missing");
        return;
    }
    let dir = scratch("same-file-symver");
    assemble(
        &dir,
        "d2",
        ".text\n.globl bar\n.type bar,@function\nbar: ret\n.globl bi\n.type bi,@function\nbi: nop\nret\n.symver bi, bar@@V2\n",
    );
    std::fs::write(dir.join("v.map"), "V1 { global: *; };\nV2 { } V1;\n").unwrap();
    let bald = bald_lld(&dir);
    let mut found = Vec::new();
    for (linker, out) in [(lld.as_path(), "lld.so"), (bald.as_path(), "bald.so")] {
        run_ok(
            Command::new(linker).current_dir(&dir).args(["-shared", "--version-script=v.map", "d2.o", "-o", out]),
            out,
        );
        found.push(dynsym_versions(&dir, out, "bar"));
    }
    assert_eq!(found[0], ["bar@@V2"], "LLD");
    assert_eq!(found[1], found[0], "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Link `-shared --version-script=v.map <inputs> -o <out>` with GNU ld 2.44
/// and with bald's GNU personality; returns each outcome as `Err(stderr)`
/// or the `.dynsym` versions defined for `prefix*`.
fn gnu_shared_pair(dir: &Path, inputs: &[&str], prefix: &str) -> [Result<Vec<String>, String>; 2] {
    [gnu_ld(), dir.join("bald/ld")].map(|linker| {
        let out = format!("{}.so", linker.parent().unwrap().file_name().unwrap().to_string_lossy());
        let output = Command::new(&linker)
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .args(["-shared", "--version-script=v.map"])
            .args(inputs)
            .args(["-o", &out])
            .output()
            .unwrap();
        if output.status.success() {
            Ok(dynsym_versions(dir, &out, prefix))
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    })
}

/// Severity: rejection. Input: hand-written (`w.o`: weak plain `bar`;
/// `v.o`: `bi` with `.symver bi, bar@@V2`; `s.o`: strong plain `bar`;
/// `-shared` with `V1 { global: bar; local: *; }; V2 { } V1;`; round-34
/// symbol-version fuzzer, gnu seed 38, reduced). Incomplete repair of F2134.
///
/// GNU ld's `_bfd_elf_add_default_symbol` does not tie `bar@@V2` to the
/// plain `bar` when `bar` already has a regular definition that the version
/// script versions differently (here `w.o`'s weak `bar`, V1). The two stay
/// separate symbols, so `s.o`'s strong `bar` simply overrides the weak plain
/// one: GNU ld 2.44 links and exports `bar@@V1` (s.o) and `bar@@V2` (v.o).
/// bald keeps `bar@@V2` apart from the weak definition (F2134; `w.o v.o`
/// alone links) but then merges the later strong plain `bar` into `bar@@V2`
/// and refuses "duplicate symbol: bar@@V2 defined in both v.o and s.o".
/// Offending: GNU default-version folding (crates/bald-resolve-symver /
/// crates/bald-resolve-dso-types/src/versions.rs, F2134 repair).
#[test]
fn gnu_strong_plain_definition_after_a_split_default_version_overrides_the_weak_plain_one() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("split-symver");
    assemble(&dir, "w", ".text\n.weak bar\n.type bar,@function\nbar: ret\n");
    assemble(&dir, "v", ".text\n.globl bi\n.type bi,@function\nbi: nop\nnop\nret\n.symver bi, bar@@V2\n");
    assemble(&dir, "s", ".text\n.globl bar\n.type bar,@function\nbar: nop\nret\n");
    std::fs::write(dir.join("v.map"), "V1 { global: bar; local: *; };\nV2 { } V1;\n").unwrap();
    let [reference, ours] = gnu_shared_pair(&dir, &["w.o", "v.o", "s.o"], "bar");
    assert_eq!(reference, Ok(vec!["bar@@V1".to_owned(), "bar@@V2".to_owned()]), "GNU ld 2.44");
    assert_eq!(ours, reference, "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection (wrong archive extraction). Input: hand-written
/// (`o0.o` calls `foo` and defines `foo_old` with `.symver foo_old,
/// foo@V1`; `o1.a(o1.o)` defines `foo_new` with `.symver foo_new,
/// foo@@V1`; `-shared` with `V1 { global: foo; local: *; };`; round-34
/// symbol-version fuzzer, gnu seed 253, reduced).
///
/// For an armap entry `foo@@V1`, GNU ld's `elf_link_add_archive_symbols`
/// looks up `foo@@V1`, then `foo@V1`, and only when neither exists the
/// plain `foo`; the first entry found decides. `foo@V1` is already defined
/// by `o0.o`, so the member is not extracted for the plain `foo` reference:
/// GNU ld 2.44 links, exporting `foo@V1` and leaving `foo` undefined. bald
/// matches the armap entry to the undefined plain `foo`, extracts `o1.o` and
/// then refuses "duplicate symbol: foo@@V1 defined in both o1.a(o1.o) and
/// o0.o" (the same objects given directly are a duplicate in both linkers).
/// Offending: GNU archive lookup of default-version armap names
/// (crates/bald-resolve-lazy-table / crates/bald-resolve-extract-members).
#[test]
fn gnu_default_version_archive_entry_stops_at_a_defined_nondefault_version() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("armap-symver");
    assemble(
        &dir,
        "o0",
        ".text\ncall foo@PLT\n.globl foo_old\n.type foo_old,@function\nfoo_old: ret\n.symver foo_old, foo@V1\n",
    );
    assemble(&dir, "o1", ".text\n.globl foo_new\n.type foo_new,@function\nfoo_new: ret\n.symver foo_new, foo@@V1\n");
    run_ok(Command::new("ar").current_dir(&dir).args(["rc", "o1.a", "o1.o"]), "ar");
    std::fs::write(dir.join("v.map"), "V1 { global: foo; local: *; };\n").unwrap();
    let [reference, ours] = gnu_shared_pair(&dir, &["o0.o", "o1.a"], "foo");
    assert_eq!(reference, Ok(vec!["foo@V1".to_owned()]), "GNU ld 2.44");
    assert_eq!(ours, reference, "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output (exports and binding). Input: hand-written (one
/// object defining a plain `foo`, `fi` with `.symver fi, foo@V2`, and `use`
/// calling `foo@PLT`; `-shared` with `V1 { }; V2 { global: *; } V1;`;
/// round-34 symbol-version fuzzer, lld seeds 1032, 1057, 1092, 1205, 1257,
/// 1270, 1309, 1334, 1353, 1665, reduced).
///
/// After parsing, LLD's `redirectSymbols` combines each non-default
/// `foo@v1` with a defined plain `foo` that the version script assigns the
/// same version `v1`: the plain symbol is redirected to `foo@v1`. LLD 23
/// (and 18) export only `fi@@V2` and `foo@V2` (no `foo@@V2`), and the
/// library's own call to `foo` binds to `foo@V2` (`R_X86_64_JUMP_SLOT
/// foo@V2`, i.e. `fi`); the same with a weak plain `foo` or with the two in
/// separate objects. bald's ld.lld personality keeps the plain `foo` as a
/// separate default-version export `foo@@V2` and binds the call to it.
/// Offending: crates/bald-resolve-symver (LLD `foo@v1`/`foo@@v1` combining
/// covers the `@@` twin but not the script-versioned plain twin).
#[test]
fn lld_nondefault_version_absorbs_the_plain_definition_the_script_gives_that_version() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: the pinned ld.lld missing");
        return;
    }
    let dir = scratch("plain-into-nondefault");
    assemble(
        &dir,
        "c",
        ".text\n.globl foo\n.type foo,@function\nfoo: ret\n.globl fi\n.type fi,@function\nfi: nop\nret\n\
         .symver fi, foo@V2\n.globl use\nuse: call foo@PLT\n",
    );
    std::fs::write(dir.join("v.map"), "V1 { };\nV2 { global: *; } V1;\n").unwrap();
    let bald = bald_lld(&dir);
    let mut found = Vec::new();
    for (linker, out) in [(lld.as_path(), "lld.so"), (bald.as_path(), "bald.so")] {
        run_ok(
            Command::new(linker).current_dir(&dir).args(["-shared", "--version-script=v.map", "c.o", "-o", out]),
            out,
        );
        let relocs = run_ok(Command::new("readelf").current_dir(&dir).args(["-rW", out]), "readelf -r");
        let slot = String::from_utf8_lossy(&relocs.stdout)
            .lines()
            .find(|line| line.contains("JUMP_SLOT"))
            .and_then(|line| line.split_whitespace().nth(4).map(str::to_owned));
        found.push((dynsym_versions(&dir, out, "foo"), slot));
    }
    assert_eq!(found[0], (vec!["foo@V2".to_owned()], Some("foo@V2".to_owned())), "LLD");
    assert_eq!(found[1], found[0], "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: hand-written (`wp.o`: weak plain `foo`;
/// `a1.o`: `f1` with `.symver f1, foo@@V1`; `a2.o`: `f2` with `.symver f2,
/// foo@@V2`; `-shared` with `V1 { global: foo; local: *; }; V2 { } V1;`;
/// round-34 symbol-version fuzzer, gnu seeds 1231 and 1550, reduced).
///
/// GNU ld ties `foo@@V1` to the plain `foo` (the script gives it V1 too) but
/// keeps `foo@@V2` separate, because the plain `foo` is a regular definition
/// the script versions differently (`_bfd_elf_add_default_symbol`, the F2134
/// rule): GNU ld 2.44 links and exports `foo@@V1` and `foo@@V2`. (Without
/// `wp.o`, or with `a1.o` first, GNU reports the multiple definition too.)
/// bald refuses every order with "multiple definition of `foo': foo@@V1 and
/// foo@@V2 are both default versions".
/// Offending: crates/bald-resolve-symver/src/lib.rs (the "both default
/// versions" check ignores the F2134 split).
#[test]
fn gnu_two_default_versions_are_allowed_when_the_plain_definition_splits_them() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("two-defaults");
    assemble(&dir, "wp", ".text\n.weak foo\n.type foo,@function\nfoo: nop\nret\n");
    assemble(&dir, "a1", ".text\n.globl f1\n.type f1,@function\nf1: ret\n.symver f1, foo@@V1\n");
    assemble(&dir, "a2", ".text\n.globl f2\n.type f2,@function\nf2: nop\nnop\nret\n.symver f2, foo@@V2\n");
    std::fs::write(dir.join("v.map"), "V1 { global: foo; local: *; };\nV2 { } V1;\n").unwrap();
    let [reference, ours] = gnu_shared_pair(&dir, &["wp.o", "a1.o", "a2.o"], "foo");
    assert_eq!(reference, Ok(vec!["foo@@V1".to_owned(), "foo@@V2".to_owned()]), "GNU ld 2.44");
    assert_eq!(ours, reference, "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output (missing export). Input: hand-written (`nv.o`:
/// `b2` with `.symver b2, bar@V2`; `pl.o`: strong plain `bar`; `d1.o`: `b1`
/// with `.symver b1, bar@@V1`; `-shared` with `V1 { global: *; }; V2 {
/// global: bar; } V1;`; round-34 symbol-version fuzzer, gnu seed 1222,
/// reduced).
///
/// GNU ld 2.44 exports `bar@V2` (nv.o), `bar@@V1` (d1.o) and the plain
/// `bar` as `bar@@V2` (the script's version), in the orders `nv pl d1`, `pl
/// d1 nv` and `pl nv d1`; without `d1.o` it hides the plain `bar` behind
/// the explicit `bar@V2`, and bald agrees there. With `d1.o` read after the
/// plain definition bald still demotes the plain `bar` to a local hidden
/// symbol: no `bar@@V2` in `.dynsym`, and the library's own calls to `bar`
/// bind locally instead of through `bar@@V2`.
/// Offending: GNU version assignment for a plain definition split from a
/// later `@@` twin (crates/bald-resolve-symver, F2134 repair).
#[test]
fn gnu_split_plain_definition_keeps_its_script_version_beside_a_nondefault_twin() {
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 missing");
        return;
    }
    let dir = scratch("split-nondefault");
    assemble(&dir, "nv", ".text\n.globl b2\n.type b2,@function\nb2: ret\n.symver b2, bar@V2\n");
    assemble(&dir, "pl", ".text\n.globl bar\n.type bar,@function\nbar: nop\nret\n");
    assemble(&dir, "d1", ".text\n.globl b1\n.type b1,@function\nb1: nop\nnop\nret\n.symver b1, bar@@V1\n");
    std::fs::write(dir.join("v.map"), "V1 { global: *; };\nV2 { global: bar; } V1;\n").unwrap();
    let [reference, ours] = gnu_shared_pair(&dir, &["nv.o", "pl.o", "d1.o"], "bar");
    assert_eq!(reference, Ok(vec!["bar@@V1".to_owned(), "bar@@V2".to_owned(), "bar@V2".to_owned()]), "GNU ld 2.44");
    assert_eq!(ours, reference, "bald");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: hand-written (`n1.o`: `x1` with `.symver x1,
/// bar@V1`; `dd1.o`: `x2` with `.symver x2, bar@@V1`; `-shared` with
/// `V1 { local: *; };`; round-34 symbol-version fuzzer, lld seed 5276,
/// reduced). Over-reach of the F661 repair.
///
/// LLD combines a defined `bar@V1` with `bar@@V1` and reports a duplicate
/// when both are strong (F661), but a `local:` pattern that matches the
/// non-default `bar@V1` makes it local first, and a local `bar@V1` takes no
/// part: LLD 23 (and 18) link and export `bar@@V1` (x2), in either input
/// order. With `V1 { };`, `V1 { global: bar; };` or `V1 { global: *; };` LLD
/// reports the duplicate, as bald does. bald also hides `bar@V1` under
/// `local: *` (n1.o alone exports nothing) but still refuses "duplicate
/// symbol: bar@@V1 defined in both dd1.o and n1.o".
/// Offending: crates/bald-resolve-symver (the F661 `@V`/`@@V` combine runs
/// before, or regardless of, version-script localization).
#[test]
fn lld_localized_nondefault_version_does_not_collide_with_the_default() {
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: the pinned ld.lld missing");
        return;
    }
    let dir = scratch("local-nondefault");
    assemble(&dir, "n1", ".text\n.globl x1\n.type x1,@function\nx1: ret\n.symver x1, bar@V1\n");
    assemble(&dir, "dd1", ".text\n.globl x2\n.type x2,@function\nx2: nop\nret\n.symver x2, bar@@V1\n");
    std::fs::write(dir.join("v.map"), "V1 { local: *; };\n").unwrap();
    let bald = bald_lld(&dir);
    let mut found = Vec::new();
    for (linker, out) in [(lld.as_path(), "lld.so"), (bald.as_path(), "bald.so")] {
        run_ok(
            Command::new(linker).current_dir(&dir).args([
                "-shared",
                "--version-script=v.map",
                "n1.o",
                "dd1.o",
                "-o",
                out,
            ]),
            out,
        );
        found.push(dynsym_versions(&dir, out, "bar"));
    }
    assert_eq!(found[0], ["bar@@V1"], "LLD");
    assert_eq!(found[1], found[0], "bald");
    let _ = std::fs::remove_dir_all(&dir);
}
