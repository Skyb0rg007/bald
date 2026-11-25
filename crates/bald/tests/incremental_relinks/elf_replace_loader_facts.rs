#![cfg(target_os = "linux")]
//! Round-39 audit: loader-visible facts of an ELF image the re-placing
//! incremental patch leaves (after 7aa9e89c4), compared with a fresh
//! (`BALD_CACHE=0`) link of the same inputs and with GNU ld.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory holding an `ld` symlink to bald for `gcc -B`.
fn scratch() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(bald_executable(), temp.path().join("ld")).unwrap();
    temp
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn readelf(image: &Path, flag: &str) -> String {
    let output = Command::new("readelf").args(["-W", flag]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Links `objects` with `gcc -B<dir>` and `link` under a cache with
/// `--incremental`, writes `edit` and recompiles it with `compile`,
/// relinks under the cache (`out`) and links fresh (`fresh`). Returns the
/// relink's stats.
fn edit_and_relink(dir: &Path, compile: &[&str], edit: (&str, &str), objects: &[&str], link: &[&str]) -> String {
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let bin = format!("-B{}", dir.display());
    let link_to = |out: &str, cache: &str, extra: &[&str]| {
        let mut args: Vec<&str> = vec![&bin];
        args.extend_from_slice(objects);
        args.extend_from_slice(&["-o", out]);
        args.extend_from_slice(link);
        args.extend_from_slice(extra);
        checked(dir, "gcc", cache, &args)
    };
    link_to("out", cache, &["-Wl,--incremental,--no-fork"]);
    std::fs::write(dir.join(edit.0), edit.1).unwrap();
    let mut args = compile.to_vec();
    args.extend_from_slice(&["-c", edit.0]);
    checked(dir, "gcc", "0", &args);
    let stats = link_to("out", cache, &["-Wl,--incremental,--no-fork,--stats"]);
    link_to("fresh", "0", &[]);
    stats
}

/// Severity: runtime. Input: compiler-generated.
///
/// A program that pins a library symbol to a version with
/// `__asm__(".symver new_fn,new_fn@V2")` makes GNU ld (and a fresh bald
/// link) require `V2` of the library in `.gnu.version_r`, and only while
/// some object still references `new_fn@V2`: once the edit that drops the
/// call is linked, the image requires `V1` alone and runs against an older
/// build of the library that lacks `V2`. The re-placing patch's proof that
/// an import lost its last reference (`bald-elf-replace-imports`'s `prove`,
/// via `Shelf::previously_named`) matches the image's import `new_fn`
/// against the names the changed object used to mention, which the object
/// spelled `new_fn@V2`, so it never sees that the import went: the patched
/// image keeps the `new_fn@V2` import, its `GLOB_DAT`/`JUMP_SLOT` relocation
/// and the `V2` requirement, and glibc refuses to start it against the older
/// library (`version 'V2' not found (required by ./out)`) where the fresh
/// link and GNU ld's output run. The same holds for a weak `.symver`
/// reference and for ld.lld links (a plain-named reference that goes links
/// in full: `new_fn loses its last import reference`). Found re-placing
/// edits that drop calls to `.symver`-pinned library functions.
#[test]
fn gnu_patch_drops_a_version_only_a_symver_reference_required() {
    if !tool_available("gcc") || !tool_available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    std::fs::write(dir.join("lib.c"), "int old_fn(int x) { return x * 10; }\nint new_fn(int x) { return x + 7; }\n")
        .unwrap();
    std::fs::write(dir.join("lib.map"), "V1 { global: old_fn; local: *; };\nV2 { global: new_fn; } V1;\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=lib.map", "-o", "libv.so"]);
    // An older build of the library, before `new_fn` was added in `V2`.
    std::fs::create_dir(dir.join("old")).unwrap();
    std::fs::write(dir.join("old.map"), "V1 { global: old_fn; local: *; };\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=old.map", "-o", "old/libv.so"]);
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nint f(int); int old_fn(int);\nint main(void) { printf(\"f=%d %d\\n\", f(3), old_fn(1)); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("f.c"),
        "__asm__(\".symver new_fn,new_fn@V2\");\nint new_fn(int);\n\
         int f(int x) { volatile int s = 0; for (int i = 0; i < x; i++) s += i * 3; return s + new_fn(x); }\n",
    )
    .unwrap();
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-c", "main.c", "f.c"]);
    let edited =
        "int f(int x) { volatile int s = 1; for (int i = 0; i < x; i++) s = s * 3 + i ^ (s >> 2); return s; }\n";
    let stats =
        edit_and_relink(dir, &["-O1", "-fPIE"], ("f.c", edited), &["main.o", "f.o"], &["-L.", "-lv", "-Wl,-rpath,old"]);
    let requires_v2 = |image: &str| readelf(&dir.join(image), "-V").contains("Name: V2");
    assert!(!requires_v2("fresh"), "fresh: {}", readelf(&dir.join("fresh"), "-V"));
    let run = |image: &str| Command::new(dir.join(image)).current_dir(dir).output().unwrap();
    let fresh = run("fresh");
    assert!(fresh.status.success(), "fresh: {}", String::from_utf8_lossy(&fresh.stderr));
    let patched = run("out");
    assert!(
        patched.status.success() && !requires_v2("out"),
        "the patched image still requires V2 of libv.so: {}\n{}\n{stats}",
        String::from_utf8_lossy(&patched.stderr),
        readelf(&dir.join("out"), "-V"),
    );
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld (and a fresh bald link) merge the x86 feature properties every
/// input must have (`GNU_PROPERTY_X86_FEATURE_1_AND`: IBT, SHSTK) by AND
/// and the ISA levels any input needs (`GNU_PROPERTY_X86_ISA_1_NEEDED`) by
/// OR, over all inputs. The re-placing patch's
/// `bald-elf-replace-image::check_metadata` (`merges_into`) compares the
/// changed object only with the image's merged note, asking whether merging
/// it in would change the note: when the changed object was the input that
/// restricted the note (built with `-fcf-protection=branch`, or with
/// `-march=x86-64-v3 -mneeded`) and is now rebuilt with the project's
/// default flags, the note should gain SHSTK (or drop to the baseline ISA
/// level) but the patch keeps the old one. The patched program's
/// `.note.gnu.property` then says `IBT` where the fresh link and GNU ld say
/// `IBT, SHSTK`, so the kernel and glibc never enable the shadow stack for
/// it and hardening checkers report it unprotected (and a stale
/// `ISA needed: x86-64-v3` would make the loader reject it on older CPUs).
/// Found changing a file's `-fcf-protection` setting under
/// `gcc -Wl,--incremental`.
#[cfg(target_arch = "x86_64")]
#[test]
fn patch_merges_cet_properties_again_when_the_restricting_object_changes() {
    if !tool_available("gcc") || !tool_available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    std::fs::write(
        dir.join("main.c"),
        "int f(int);\nvoid _start(void) { long status = f(3) & 255;\n\
         __asm__ volatile (\"syscall\" : : \"a\"(60L), \"D\"(status) : \"rcx\", \"r11\", \"memory\");\n\
         __builtin_unreachable(); }\n",
    )
    .unwrap();
    let source =
        "int f(int x) { volatile int s = 1; for (int i = 0; i < x; i++) s = s * 3 + i ^ (s >> 2); return s; }\n";
    std::fs::write(dir.join("f.c"), source).unwrap();
    checked(dir, "gcc", "0", &["-O1", "-fcf-protection=full", "-c", "main.c"]);
    checked(dir, "gcc", "0", &["-O1", "-fcf-protection=branch", "-c", "f.c"]);
    // Only these two inputs participate in the AND property. Distribution CRT
    // objects need not carry CET notes, even when GCC accepts the flags.
    let stats = edit_and_relink(
        dir,
        &["-O1", "-fcf-protection=full"],
        ("f.c", source),
        &["main.o", "f.o"],
        &["-nostdlib", "-Wl,-e,_start"],
    );
    let features = |image: &str| {
        let notes = readelf(&dir.join(image), "-n");
        notes.lines().find(|line| line.contains("x86 feature:")).map(|line| line.trim().to_owned()).unwrap_or_default()
    };
    assert!(features("fresh").contains("SHSTK"), "fresh: {}", features("fresh"));
    assert_eq!(features("out"), features("fresh"), "the patched image keeps the old CET properties\n{stats}");
    checked(dir, "gcc", "0", &["-nostdlib", "main.o", "f.o", "-Wl,-e,_start", "-o", "reference"]);
    assert_eq!(features("fresh"), features("reference"));
    let run = |image| Command::new(dir.join(image)).status().unwrap().code();
    assert_eq!(run("out"), run("reference"));
    assert_eq!(run("fresh"), run("reference"));
}
