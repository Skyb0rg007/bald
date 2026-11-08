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
    PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld")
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
    clang(&dir, "q", "int qq_fn(void) { return 1; }\n", &["-shared"], "libq.so");
    clang(&dir, "m", "int main(void) { return 0; }\n", &["-c"], "m.o");
    let bald = bald_lld(&dir);
    let mut found = Vec::new();
    for (linker, exe) in [(lld.as_path(), "ref.out"), (bald.as_path(), "bald.out")] {
        run_ok(
            Command::new("clang")
                .current_dir(&dir)
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", linker.display()))
                .args(["-pie", "m.o", "-L.", "-Wl,--as-needed", "-lq", "-Wl,--undefined-glob=qq_*", "-o", exe]),
            exe,
        );
        found.push(dynsym_names(&dir, exe).iter().any(|name| name == "qq_fn"));
    }
    assert!(found[0], "LLD imports qq_fn");
    assert!(found[1], "bald imports qq_fn");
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
