#![cfg(target_os = "linux")]
//! Round-34 audit of ELF input and library discovery (LIBSEARCH), against GNU
//! ld 2.42 (native `/usr/bin/ld`), GNU ld 2.44 (`x86_64-linux-gnu-ld.bfd`) and
//! ld.lld 23.1.1.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-libsearch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// `_start` calls `foo`; `foo.o` defines it; `baz.o` defines `baz`.
fn objects(dir: &Path) {
    assemble(dir, "start", ".globl _start\n_start: call foo\n mov %eax, %edi\n mov $60, %eax\n syscall");
    assemble(dir, "foo", ".globl foo\n.type foo,@function\nfoo: mov $1, %eax\n ret");
    assemble(dir, "baz", ".globl baz\n.type baz,@function\nbaz: mov $7, %eax\n ret");
}

fn ar(dir: &Path, args: &[&str]) {
    let out = Command::new("ar").current_dir(dir).args(args).output().unwrap();
    assert!(out.status.success(), "ar {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

/// Severity: accepts-invalid.
///
/// Reference rule: GNU ld 2.42 and 2.44 (`elf_link_add_archive_symbols`)
/// refuse an archive that has members but no archive symbol table: "error
/// adding symbols: archive has no index; run ranlib to add one" (an empty
/// archive is accepted). GNU also extracts by that index, so a stale index
/// naming the wrong member leaves the symbol undefined; bald reads member
/// symbols instead. ld.lld 23 ignores the index and links (bald's ld.lld
/// personality matches).
///
/// Repro: `ar rcS libfoo.a foo.o; ld start.o libfoo.a` fails with GNU ld;
/// bald (GNU personality) links.
///
/// Offending code: GNU-mode archive expansion
/// (`crates/bald-input-expansion-units/src/archive.rs` `expand`,
/// `crates/bald-input-archive`), which never consults the armap.
#[test]
fn a34_libsearch_02_gnu_refuses_an_archive_without_an_index() {
    let dir = scratch("noindex");
    objects(&dir);
    ar(&dir, &["rcS", "libfoo.a", "foo.o"]);
    let out = link(&dir, "ld", &["start.o", "libfoo.a", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "GNU ld refuses an archive without an index; bald linked");
    assert!(stderr.contains("archive has no index"), "{stderr}");
}

/// Severity: wrong-output (wrong library / accepts-invalid).
///
/// Reference rule: `-nostdlib` makes both GNU ld ("Only search library
/// directories explicitly specified on the command line. Library directories
/// specified in linker scripts (including linker scripts specified on the
/// command line) are ignored"; `ldfile_add_library_path` drops non-cmdline
/// dirs under `only_cmd_line_lib_dirs`) and ld.lld 23 (`readSearchDir` skips
/// the push when `ctx.arg.nostdlib`) ignore `SEARCH_DIR`, from `-T` scripts and
/// from positional scripts. GNU ld 2.42/2.44: "cannot find -lfoo"; ld.lld 23:
/// "unable to find library -lfoo".
///
/// Repro: `echo 'SEARCH_DIR(d)' > sd.ld; ld -nostdlib start.o sd.ld -lfoo`
/// with `d/libfoo.a`; bald links `d/libfoo.a` in both personalities.
///
/// Offending code: `crates/bald-args-script/src/lib.rs` (script
/// `search_dirs` pushed into `lib_dirs`/`search_dirs` regardless of
/// `-nostdlib`) and `crates/bald-input-load/src/lib.rs` `note_search_dirs`
/// for positional scripts.
#[test]
fn a34_libsearch_03_nostdlib_ignores_script_search_dirs() {
    let dir = scratch("nostdlib");
    objects(&dir);
    std::fs::create_dir_all(dir.join("d")).unwrap();
    ar(&dir, &["rcs", "d/libfoo.a", "foo.o"]);
    std::fs::write(dir.join("sd.ld"), "SEARCH_DIR(d)\n").unwrap();
    std::fs::write(dir.join("full.ld"), "SEARCH_DIR(d)\nSECTIONS { .text : { *(.text) } }\n").unwrap();
    for personality in ["ld", "ld.lld"] {
        for args in [
            &["-nostdlib", "start.o", "sd.ld", "-lfoo", "-o", "out"][..],
            &["-nostdlib", "start.o", "-T", "full.ld", "-lfoo", "-o", "out"][..],
        ] {
            let out = link(&dir, personality, args);
            assert!(
                !out.status.success(),
                "{personality} {args:?}: -nostdlib must ignore the script's SEARCH_DIR, but bald found d/libfoo.a"
            );
        }
    }
}

/// Severity: rejection.
///
/// Reference rule: GNU ld 2.42/2.44 open thin-archive members only when the
/// archive index makes them needed, so a thin archive whose unneeded member
/// file was deleted links; only a needed missing member is an error
/// ("error opening thin archive member"). ld.lld 23 opens every member up
/// front and errors (bald's ld.lld personality matches).
///
/// Repro: `ar rcsT libm.a foo.o baz.o; rm baz.o; ld start.o libm.a` links
/// with GNU ld; bald (GNU personality) fails "thin archive member: cannot open
/// baz.o".
///
/// Offending code: `crates/bald-input-archive` (thin member loading during
/// archive expansion, before any member is selected).
#[test]
fn a34_libsearch_05_gnu_thin_archive_tolerates_a_missing_unneeded_member() {
    let dir = scratch("thinmissing");
    objects(&dir);
    ar(&dir, &["rcsT", "libm.a", "foo.o", "baz.o"]);
    std::fs::remove_file(dir.join("baz.o")).unwrap();
    let out = link(&dir, "ld", &["start.o", "libm.a", "-o", "out"]);
    assert!(out.status.success(), "GNU ld links; bald: {}", String::from_utf8_lossy(&out.stderr));
}

/// Severity: missing-diagnostic (fatal under `--fatal-warnings`).
///
/// Reference rule: ld.lld 23 `LinkerDriver::addFile` (archive case, lazy
/// members) warns "<archive>: archive member '<name>' is neither ET_REL nor
/// LLVM bitcode" for every member that is not a relocatable ELF object or
/// bitcode: text files, zero-length members, nested archives. bald warns only
/// for non-relocatable ELF members.
///
/// Repro: `ar rcs libj.a junk.txt foo.o; ld.lld --fatal-warnings start.o
/// libj.a` fails with LLD 23; bald (ld.lld personality) links silently.
///
/// Offending code: `crates/bald-input-expansion-units/src/archive.rs` `expand`
/// (`foreign` members become silent empty `MemberUnit`s).
#[test]
fn a34_libsearch_06_lld_warns_for_non_object_archive_members() {
    let dir = scratch("junkmember");
    objects(&dir);
    std::fs::write(dir.join("junk.txt"), "hello text\n").unwrap();
    std::fs::write(dir.join("zero.o"), "").unwrap();
    ar(&dir, &["rcs", "libj.a", "junk.txt", "zero.o", "foo.o"]);
    let out = link(&dir, "ld.lld", &["start.o", "libj.a", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    for member in ["junk.txt", "zero.o"] {
        assert!(
            stderr.lines().any(|line| line.contains(member) && line.contains("is neither ET_REL nor LLVM bitcode")),
            "LLD 23 warns for {member}; bald: {stderr}"
        );
    }
    let out = link(&dir, "ld.lld", &["--fatal-warnings", "start.o", "libj.a", "-o", "out"]);
    assert!(!out.status.success(), "LLD 23 fails under --fatal-warnings");
}

/// Severity: acceptance under `--fatal-warnings`.
///
/// Reference rule: ld.lld 23 reports "archive member 'x' is neither ET_REL
/// nor LLVM bitcode" through `Warn(ctx)`, so `--fatal-warnings` turns it into
/// an error and the link fails. bald prints the same warning for an ELF
/// executable member, but with a bare `eprintln!` that the warning counter
/// never sees, so `--fatal-warnings` still links (exit 0).
///
/// Repro: `ld -o exe baz.o -e baz; cp exe exe.o; ar rcs libexe.a exe.o;
/// ld.lld --fatal-warnings start.o foo.o libexe.a` fails with LLD 23; bald
/// (ld.lld personality) warns and exits 0.
///
/// Offending code: `crates/bald-input-expansion-units/src/archive.rs` `expand`
/// (`eprintln!("bald: warning: archive member ...")`).
#[test]
fn a34_libsearch_07_lld_fatal_warnings_covers_non_relocatable_archive_member() {
    let dir = scratch("execmember");
    objects(&dir);
    let out = link(&dir, "ld.lld", &["-e", "baz", "baz.o", "-o", "exe.o"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    ar(&dir, &["rcs", "libexe.a", "exe.o"]);
    let out = link(&dir, "ld.lld", &["start.o", "foo.o", "libexe.a", "-o", "out"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && stderr.contains("is neither ET_REL nor LLVM bitcode"), "{stderr}");
    let out = link(&dir, "ld.lld", &["--fatal-warnings", "start.o", "foo.o", "libexe.a", "-o", "out"]);
    assert!(
        !out.status.success(),
        "LLD 23 fails under --fatal-warnings; bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
