#![cfg(target_os = "linux")]
//! Round-38 audit: what the loader sees of an ELF image the re-placing
//! incremental patch leaves (after 99ec9e610 and 6922840b0), compared with
//! a fresh (`BALD_CACHE=0`) link of the same inputs and with the reference
//! linkers.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory holding `ld` and `ld.lld` symlinks to bald.
fn scratch() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    for name in ["ld", "ld.lld"] {
        std::os::unix::fs::symlink(bald_executable(), temp.path().join(name)).unwrap();
    }
    temp
}

/// Runs `program` in `dir` with `args` and relink cache `cache`; returns
/// stderr.
fn checked(dir: &Path, program: &str, cache: &str, args: &[&str]) -> String {
    let output = Command::new(program).current_dir(dir).env("BALD_CACHE", cache).args(args).output().unwrap();
    assert!(output.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `program` with `LD_LIBRARY_PATH=libraries`: (success, stdout,
/// stderr).
fn run_with(program: &Path, libraries: &Path) -> (bool, String, String) {
    let output = Command::new(program).env("LD_LIBRARY_PATH", libraries).output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn readelf(image: &Path, flag: &str) -> String {
    let output = Command::new("readelf").args(["-W", flag]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Links `objects` with `driver` and `link` under a cache with
/// `--incremental`, writes `edit` and recompiles it with `compile`,
/// relinks under the cache (`out`) and links fresh (`fresh`). Returns the
/// relink's stats.
fn edit_and_relink(
    dir: &Path,
    driver: &str,
    compile: &[&str],
    edit: (&str, &str),
    objects: &[&str],
    link: &[&str],
) -> String {
    let cache = dir.join("cache");
    let cache = cache.to_str().unwrap();
    let link_to = |out: &str, cache: &str, extra: &[&str]| {
        let mut args: Vec<&str> = objects.to_vec();
        args.extend_from_slice(&["-o", out]);
        args.extend_from_slice(link);
        args.extend_from_slice(extra);
        checked(dir, driver, cache, &args)
    };
    link_to("out", cache, &["-Wl,--incremental,--no-fork"]);
    std::fs::write(dir.join(edit.0), edit.1).unwrap();
    let mut args = compile.to_vec();
    args.extend_from_slice(&["-c", edit.0]);
    checked(dir, compile[0], "0", &args[1..]);
    let stats = link_to("out", cache, &["-Wl,--incremental,--no-fork,--stats"]);
    link_to("fresh", "0", &[]);
    stats
}

/// A function body with room to move: a re-placing patch moves a grown
/// function and leaves a jump at its old address.
const ROOM: &str = "{ volatile int s = 1; for (int i = 0; i < x; i++) s = s * 3 + i ^ (s >> 2); return s; }";

/// Severity: runtime. Input: compiler-generated.
///
/// LLD marks a version a library is required for `VER_FLG_WEAK` in
/// `.gnu.version_r` when only weak references use it, and clears the mark
/// once a strong reference does; glibc's loader then only warns where the
/// library lacks a weak version (`weak version 'V1' not found`) and refuses
/// to load the program where it lacks a strong one. A fresh bald ld.lld link
/// does the same. The re-placing patch (`bald-elf-replace-dynsym`'s
/// `Requirements`) writes a version it adds with flags 0 and keeps the
/// flags of a version the image already requires: an edit adding
/// `if (optional) optional(x);` against a library of the link, whose
/// version only that weak reference needs, leaves a strong requirement, so
/// the patched program fails to start against a build of the library
/// without that version, which a full link's runs against. The other
/// direction shows in a hello world: an edit adding a `puts` call to a
/// clang PIE keeps `GLIBC_2.2.5` weak (only crtbegin's weak
/// `__cxa_finalize` used it) where a full link clears it. Found comparing
/// `readelf -V` of re-placed clang `-fuse-ld=lld` PIEs with fresh links.
#[test]
fn lld_patch_keeps_a_weakly_needed_version_weak() {
    if !tool_available("clang") || !tool_available("gcc") || !tool_available("readelf") {
        eprintln!("skipping: clang, gcc or readelf not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    let library = "int needed_fn(int x) { return x * 10; }\nint optional_fn(int x) { return x + 7; }\n";
    std::fs::write(dir.join("lib.c"), library).unwrap();
    std::fs::write(dir.join("lib.map"), "V1 { global: needed_fn; optional_fn; local: *; };\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=lib.map", "-o", "libopt.so"]);
    // A build of the library without the version (`V2` only).
    std::fs::create_dir(dir.join("other")).unwrap();
    std::fs::write(dir.join("other.map"), "V2 { global: needed_fn; optional_fn; local: *; };\n").unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-Wl,--version-script=other.map", "-o", "other/libopt.so"]);
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nint f(int);\nint main(void) { printf(\"f=%d\\n\", f(3)); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("f.c"), format!("int f(int x) {ROOM}\n")).unwrap();
    checked(dir, "clang", "0", &["-O1", "-fPIE", "-c", "main.c", "f.c"]);
    let edited = "extern int optional_fn(int) __attribute__((weak));\n\
                  int f(int x) { volatile int s = 0; for (int i = 0; i < x; i++) s += i * 3;\n\
                  return s + (optional_fn ? optional_fn(x) : 9); }\n";
    let ld_path = format!("--ld-path={}", dir.join("ld.lld").display());
    let stats = edit_and_relink(
        dir,
        "clang",
        &["clang", "-O1", "-fPIE"],
        ("f.c", edited),
        &["main.o", "f.o"],
        &["-fuse-ld=lld", &ld_path, "-pie", "-L.", "-lopt"],
    );
    let flags = |image: &str| {
        let listing = readelf(&dir.join(image), "-V");
        listing.lines().find(|line| line.contains("Name: V1")).map(|line| line.trim().to_owned()).unwrap_or_default()
    };
    assert!(flags("fresh").contains("Flags: WEAK"), "fresh: {}", readelf(&dir.join("fresh"), "-V"));
    let (fresh_ok, fresh_out, _) = run_with(&dir.join("fresh"), &dir.join("other"));
    assert!(fresh_ok && fresh_out == "f=18\n", "fresh link against a library without V1: {fresh_out}");
    let (ok, out, err) = run_with(&dir.join("out"), &dir.join("other"));
    assert!(
        ok && out == fresh_out,
        "the patched program needs V1 of libopt.so strongly ({}), where a full link needs it weakly: \
         {out:?} {err}\n{stats}",
        flags("out")
    );
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// GNU ld sets `EI_OSABI` to `ELFOSABI_GNU` (3) when its output has a
/// `STB_GNU_UNIQUE` (or `STT_GNU_IFUNC`) symbol, since those values are in
/// the OS-specific range; a fresh bald link does the same. g++ gives every
/// static local of an inline function (and every static data member of a
/// class template) `STB_GNU_UNIQUE` binding. An edit that adds the first
/// such function to a C++ program is re-placed (`bald-elf-replace`) with
/// the unique symbol in `.symtab` (and, with `-rdynamic`, in `.dynsym`),
/// but the header keeps `ELFOSABI_SYSV`: `file` calls the patched program
/// `SYSV` where a full link's is `GNU/Linux`, and `readelf` shows the
/// symbol's binding as `<OS specific>: 10` instead of `UNIQUE`, so the
/// loader view a full link has (`loader_view`'s dynamic symbol binding)
/// differs. Found editing a two-file C++ program under `g++
/// -Wl,--incremental`.
#[test]
fn gnu_patch_marks_the_gnu_abi_for_a_new_unique_symbol() {
    if !tool_available("g++") {
        eprintln!("skipping: g++ not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    std::fs::write(
        dir.join("main.cpp"),
        "#include <cstdio>\nint f(int);\nint main() { std::printf(\"f=%d\\n\", f(3)); }\n",
    )
    .unwrap();
    std::fs::write(dir.join("f.cpp"), format!("int f(int x) {ROOM}\n")).unwrap();
    let compile = ["g++", "-O1", "-fPIE"];
    checked(dir, "g++", "0", &["-O1", "-fPIE", "-c", "main.cpp", "f.cpp"]);
    let edited = "inline int &counter() { static int n = 5; return n; }\n\
                  int f(int x) { volatile int s = 0; for (int i = 0; i < x; i++) s += i * 3; return s + ++counter(); }\n";
    let dash_b = format!("-B{}", dir.display());
    let stats =
        edit_and_relink(dir, "g++", &compile, ("f.cpp", edited), &["main.o", "f.o"], &[dash_b.as_str(), "-rdynamic"]);
    let osabi = |image: &str| std::fs::read(dir.join(image)).unwrap()[7];
    assert_eq!(osabi("fresh"), 3, "a full link marks the GNU ABI");
    let unique = |image: &str| {
        readelf(&dir.join(image), "--dyn-syms")
            .lines()
            .find(|line| line.contains("_ZZ7countervE1n"))
            .map(|line| line.split_whitespace().skip(4).take(1).collect::<String>())
            .unwrap_or_default()
    };
    assert_eq!(unique("fresh"), "UNIQUE");
    assert_eq!(
        (osabi("out"), unique("out")),
        (3, "UNIQUE".to_owned()),
        "the patched image keeps ELFOSABI_SYSV with a unique symbol\n{stats}"
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// A link makes a copy relocation for a shared library's variable only
/// while some object reads it directly (a PIE's `-fPIE` code reads extern
/// data PC-relatively); GNU ld 2.44 and a fresh bald link of objects that
/// only take its address in data (`int *slot = &table[3];`) import it with
/// an `R_X86_64_64 table + 0xc` instead. A re-placing patch of an edit that
/// drops the last direct read but keeps such a pointer keeps the image's
/// `R_X86_64_COPY` and its 16-byte `.dynsym` definition of `table`
/// (`bald-elf-replace-image`'s `copied_imports` binds the remaining
/// reference to the copy): the program then carries the library's object
/// size, and against a newer build of the library whose `table` has grown
/// the loader warns that `table` has a different size and copies only 16
/// bytes, which the library itself then reads through: `lib_sum()` returns
/// 10 instead of the 36 a full link's program prints. Found editing a
/// program that uses a library's lookup table through a pointer.
#[test]
fn patch_drops_a_copy_relocation_whose_last_direct_read_goes() {
    if !tool_available("gcc") || !tool_available("readelf") {
        eprintln!("skipping: gcc or readelf not available");
        return;
    }
    let temp = scratch();
    let dir = temp.path();
    let library = |n: usize| {
        let values = (1..=n).map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
        format!(
            "int table[{n}] = {{{values}}};\n\
             int lib_sum(void) {{ int s = 0; for (int i = 0; i < {n}; i++) s += table[i]; return s; }}\n"
        )
    };
    std::fs::write(dir.join("lib.c"), library(4)).unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "lib.c", "-o", "libt.so"]);
    std::fs::create_dir(dir.join("newer")).unwrap();
    std::fs::write(dir.join("newer.c"), library(8)).unwrap();
    checked(dir, "gcc", "0", &["-shared", "-fPIC", "newer.c", "-o", "newer/libt.so"]);
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nint use(void); int lib_sum(void);\n\
         int main(void) { printf(\"%d %d\\n\", use(), lib_sum()); return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("use.c"),
        "extern int table[];\n\
         int use(void) { volatile int s = 0; for (int i = 0; i < 40; i++) s += i * table[i & 3]; return s + table[2]; }\n",
    )
    .unwrap();
    checked(dir, "gcc", "0", &["-O1", "-fPIE", "-c", "main.c", "use.c"]);
    let edited = "extern int table[];\nint *slot = &table[3];\n\
                  int use(void) { volatile int s = 0; for (int i = 0; i < 40; i++) s += i ^ 5; return s + *slot; }\n";
    let dash_b = format!("-B{}", dir.display());
    let stats = edit_and_relink(
        dir,
        "gcc",
        &["gcc", "-O1", "-fPIE"],
        ("use.c", edited),
        &["main.o", "use.o"],
        &[dash_b.as_str(), "-L.", "-lt"],
    );
    let copies = |image: &str| readelf(&dir.join(image), "-r").contains("R_X86_64_COPY");
    assert!(!copies("fresh"), "a full link imports table without a copy");
    let (_, fresh, _) = run_with(&dir.join("fresh"), &dir.join("newer"));
    assert_eq!(fresh, "784 36\n");
    let (_, patched, err) = run_with(&dir.join("out"), &dir.join("newer"));
    assert!(
        !copies("out") && patched == fresh,
        "the patched image keeps a copy relocation of table: {patched:?} {err}\n{stats}"
    );
}
