#![cfg(target_os = "linux")]
//! Round-19 audit: differential fuzzing of the resolution demand caches
//! (DSO/group demand catalogs, first-read reuse, liveness-unchanged scan
//! skipping, COMMON query ordering, LTO archive selection followed by DSO
//! catalog reuse, symbol-rank fast paths) against GNU ld 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"))
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and `ref/ld`
/// (GNU ld 2.44, when installed), for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit19-caches-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bald", "ref"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink(bald_executable(), dir.join("bald/ld")).unwrap();
    if gnu_ld().is_file() {
        std::os::unix::fs::symlink(gnu_ld(), dir.join("ref/ld")).unwrap();
    }
    dir
}

/// Compile `source` with `gcc -O2 <flags> -c` into `dir/<stem>.o`.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .arg("-O2")
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link `args` with `gcc -B<dir>/<linker>` into `<linker>.out`; on success
/// return the program's output.
fn gcc_link_and_run(dir: &Path, linker: &str, args: &[&str]) -> Result<String, String> {
    let out = format!("{linker}.out");
    let link = Command::new("gcc")
        .arg(format!("-B{}", dir.join(linker).display()))
        .args(args)
        .args(["-o", &out])
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return Err(String::from_utf8_lossy(&link.stderr).into_owned());
    }
    let run = Command::new(dir.join(&out)).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "{linker} program failed: {}", String::from_utf8_lossy(&run.stderr));
    Ok(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// Severity: rejection. Input: compiler-generated (`-fcommon` C built with
/// `gcc -flto`, a program that overrides one function of its own static
/// library and shares a tentative global with it; round-19 cache fuzzer
/// seed 1003, reduced).
///
/// A COMMON symbol never makes an archive member that only holds another
/// COMMON of the same name a real provider. With `main.o libx.a`, `main.o`
/// holding `int counter;` (common) and `int helper(void)`, and the GCC IR
/// member `libx.a(lib.o)` holding `int counter;` and its own `helper`,
/// GNU ld 2.44 does not add the member's symbols to the link (it is only
/// probed by the plugin): it links and prints `1` (`-rdynamic` and
/// `-shared` do not export the member's other functions either). bald's
/// GNU personality treats the member as extracted for the common, adds its
/// definitions, and refuses the link: "duplicate symbol: helper defined in
/// both libx.a(lib.o) and main.o". The same happens with a fat LTO member
/// or an IR `main.o`; with `-rdynamic`/`-shared` and no duplicate, bald
/// exports the member's unrelated functions (`m_a00`) that GNU's output
/// does not contain.
/// Likely: crates/bald-link-lto-plugin/src/runtime.rs (the "COMMON in
/// claimed IR" rescan) / crates/bald-resolve-extract-seeds (GCC IR common
/// counted as a definition for a common).
#[test]
fn gcc_ir_common_member_does_not_bring_duplicate_definitions() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("ir-common-dup");
    cc(
        &dir,
        "main",
        &["-fcommon"],
        "#include <stdio.h>\nint counter;\nint helper(void) { return 1; }\n\
         int main(void) { printf(\"%d\\n\", counter + helper()); return 0; }\n",
    );
    cc(&dir, "lib", &["-fcommon", "-flto"], "int counter;\nint helper(void) { return 2; }\n");
    ok(Command::new("ar").args(["rcs", "libx.a", "lib.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "libx.a"];
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("1\n"), "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    assert_eq!(bald.as_deref(), Ok("1\n"), "a COMMON-only IR member must not add its definitions");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Build `lib<stem>.so` (soname `lib<stem>.so`) from C `source` in `dir`.
fn shared(dir: &Path, stem: &str, source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .args(["-O1", "-fPIC", "-shared", &format!("{stem}.c"), "-o", &format!("lib{stem}.so")])
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .current_dir(dir),
        "gcc -shared",
    );
}

/// The `NEEDED` entries of `dir/file`.
fn needed(dir: &Path, file: &str) -> Vec<String> {
    let out = ok(Command::new("readelf").args(["-dW", file]).current_dir(dir), "readelf -d");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).map(|name| name.trim_end_matches(']').to_owned()))
        .filter(|name| name.starts_with("libs"))
        .collect()
}

/// Severity: runtime. Input: compiler-generated (a program linking a
/// `--start-group` of two shared libraries that export the same function
/// and a static library that calls it, with `--as-needed` as Ubuntu's gcc
/// passes by default; round-19 cache fuzzer, hand-reduced from the
/// group/as-needed rescan sweep).
///
/// GNU ld decides an `--as-needed` library when it reads it, and on a group
/// rescan reconsiders a library not yet needed only for symbols that are
/// still undefined at that point. With `main.o --as-needed --start-group
/// -ls2 -ls1 libA.a --end-group`, `main.o` referencing `c` (only in
/// `libs1.so`) and `a` (in `libA.a(a.o)`, which calls `s`, exported by both
/// libraries): `libs2.so` is not needed at its first read, `libs1.so` is
/// (for `c`), and when `a.o` is extracted `s` already resolves to
/// `libs1.so`, so the rescan leaves `libs2.so` out. GNU ld 2.44 records only
/// `NEEDED libs1.so` and the program prints `1 5`. bald's GNU personality
/// keeps `libs2.so` on the rescan as if `s` were still undefined at its
/// position (the later group member `libs1.so`, kept in the first pass, is
/// ignored), adds `NEEDED libs2.so` before `libs1.so`, and `s` binds to
/// `libs2.so` at run time: the program prints `2 5`. Without the group, or
/// with `libs1.so` before `libs2.so`, bald agrees.
/// Likely: crates/bald-resolve-extract-demand/src/lib.rs
/// (`Demand::shared_before`/`shared_definition_before` take preceding
/// providers by input index, not by group-pass position, when
/// `group_libraries.rs` `Libraries::update` asks about a rescan pass).
#[test]
fn group_rescan_does_not_keep_a_library_whose_symbol_an_earlier_pass_resolved() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("group-rescan-shared-export");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int a(void);\nextern int c;\n\
         int main(void) { printf(\"%d %d\\n\", a(), c); return 0; }\n",
    );
    cc(&dir, "a", &["-fPIC"], "extern int s(void);\nint a(void) { return s(); }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&dir), "ar");
    shared(&dir, "s1", "int s(void) { return 1; }\nint c = 5;\n");
    shared(&dir, "s2", "int s(void) { return 2; }\n");
    let args = ["-L.", "main.o", "-Wl,--as-needed", "-Wl,--start-group", "-ls2", "-ls1", "libA.a", "-Wl,--end-group"];
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("1 5\n"), "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out"), ["libs1.so"], "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let bald_needed = needed(&dir, "bald.out");
    assert_eq!(
        (bald.as_deref(), bald_needed.as_slice()),
        (Ok("1 5\n"), &["libs1.so".to_owned()][..]),
        "`s` was resolved by libs1.so before the group rescan reached libs2.so"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (a program linking
/// `-Wl,--start-group libgen.a -lshared -Wl,--end-group`, where the shared
/// library calls back into the static one, with `--as-needed` as Ubuntu's
/// gcc passes by default; round-19 hand-written group/as-needed sweep).
///
/// GNU ld rescans a group until no member is extracted, and an
/// `--as-needed` library kept when it is read contributes its undefined
/// references to that rescan like any other needed library. With
/// `main.o libA.a --as-needed --start-group libG.a -ls --end-group`,
/// `libA.a(a.o)` calling `f` (only in `libs.so`) and `libs.so`'s `f`
/// calling `g` (only in `libG.a(g.o)`, listed before `libs.so` in the
/// group): `libs.so` is needed when it is read, and the rescan extracts
/// `g.o`. GNU ld 2.44 links and the program prints `ctor g` and `107 107`
/// (`NEEDED libs.so`). bald's GNU personality never extracts `g.o`: it
/// refuses the link with "./libs.so: undefined reference to `g'", and with
/// `--allow-shlib-undefined` the program dies with "symbol lookup error:
/// ./libs.so: undefined symbol: g". The same happens when `libs.so` only
/// becomes needed on a rescan (`--start-group libG.a -ls libA.a
/// --end-group`). With `--no-as-needed`, or `libG.a` after `-ls` in the
/// group, bald agrees: an as-needed library's references never send the
/// rescan back to a group archive that precedes it.
/// Likely: crates/bald-resolve-extract/src/group_libraries.rs /
/// crates/bald-resolve-extract/src/engine.rs (conditional DSO events are
/// published at the pass that keeps the library, but no further pass is
/// run for the archives before it).
#[test]
fn group_rescan_extracts_members_an_as_needed_library_references() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("group-asneeded-callback");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int a(void);\nextern int f(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", a(), f ? f() : -1); return 0; }\n",
    );
    cc(&dir, "a", &["-fPIC"], "extern int f(void);\nint a(void) { return f(); }\n");
    cc(
        &dir,
        "g",
        &["-fPIC"],
        "#include <stdio.h>\nint g(void) { return 7; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor g\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&dir), "ar");
    ok(Command::new("ar").args(["rcs", "libG.a", "g.o"]).current_dir(&dir), "ar");
    shared(&dir, "s", "extern int g(void);\nint f(void) { return 100 + g(); }\n");
    let args = ["-L.", "main.o", "libA.a", "-Wl,--as-needed", "-Wl,--start-group", "libG.a", "-ls", "-Wl,--end-group"];
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("ctor g\n107 107\n"), "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out"), ["libs.so"], "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    assert_eq!(bald.as_deref(), Ok("ctor g\n107 107\n"), "the group rescan must extract g.o for libs.so");
    assert_eq!(needed(&dir, "bald.out"), ["libs.so"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (a `gcc -flto` program
/// whose shared library `libs.so` was linked without its dependency
/// `libu.so`, with `-lu` listed before `-ls` under `--as-needed`, as
/// Ubuntu's gcc passes by default; round-19 hand-written LTO/as-needed
/// sweep around the catalog reuse after LTO archive selection, 99f335b0e).
///
/// After the LTO plugin has produced its objects GNU ld rescans the input
/// libraries, and an `--as-needed` library that was not needed when first
/// read is reloaded and kept if it now satisfies a non-weak reference from a
/// needed shared library that does not list it in `DT_NEEDED`. With
/// `main.o libA.a z.o --as-needed -lu -ls` (any IR input, here an unrelated
/// `z.o` built with `-flto`; `libA.a(a.o)` calls `f` in `libs.so`, whose `f`
/// calls `h`, defined only in `libu.so`): GNU ld 2.44 links, records
/// `NEEDED libu.so` and `NEEDED libs.so`, and the program prints `105`
/// (without any IR input GNU refuses the link, and so does bald). bald's
/// GNU personality does not reconsider `libu.so` for the shared library's
/// reference on the post-plugin rescan and refuses the link: "./libs.so:
/// undefined reference to `h'". The same with every object built with
/// `-flto`.
/// Likely: crates/bald-link-lto/src/lib.rs (the GNU `as_needed_libraries_
/// demanded` query after archive selection) /
/// crates/bald-resolve-extract-demand (DSO references are not demand at
/// the plugin rescan).
#[test]
fn post_plugin_rescan_keeps_an_as_needed_library_a_needed_library_references() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("lto-rescan-dso-reference");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int a(void);\nint main(void) { printf(\"%d\\n\", a()); return 0; }\n",
    );
    cc(&dir, "a", &["-fPIC"], "extern int f(void);\nint a(void) { return f(); }\n");
    cc(&dir, "z", &["-flto"], "int unrelated(void) { return 1; }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&dir), "ar");
    shared(&dir, "u", "int h(void) { return 5; }\n");
    shared(&dir, "s", "extern int h(void);\nint f(void) { return 100 + h(); }\n");
    let args = ["-flto", "-L.", "main.o", "libA.a", "z.o", "-Wl,--as-needed", "-lu", "-ls"];
    let needed_all = |file: &str| {
        let out = ok(Command::new("readelf").args(["-dW", file]).current_dir(&dir), "readelf -d");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)") && (line.contains("libu.so") || line.contains("libs.so")))
            .count()
    };
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("105\n"), "GNU ld 2.44 reference changed");
        assert_eq!(needed_all("ref.out"), 2, "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    assert_eq!(bald.as_deref(), Ok("105\n"), "the post-plugin rescan must keep libu.so for libs.so's `h`");
    assert_eq!(needed_all("bald.out"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose link line lists a shared library before the static library that
/// needs it, `-lshared libuser.a`, under `--as-needed` as Ubuntu's gcc
/// passes by default; round-19 hand-written LTO/as-needed sweep around the
/// DSO demand catalog reused after LTO archive selection, 99f335b0e).
///
/// GNU ld decides an `--as-needed` library when it is read: with
/// `main.o --as-needed -ls libA.a`, nothing references `f` when `libs.so` is
/// read, so it is dropped together with its definition, and the strong
/// reference to `f` from the extracted IR member `libA.a(a.o)` is
/// undefined: GNU ld 2.44 refuses the link ("undefined reference to `f'"),
/// as does bald without `-ls` ("undefined symbol: f (strong reference from
/// claimed IR)") and both linkers without `-flto`. With `-flto` and the
/// dropped `-ls` on the line, bald links silently: it drops `libs.so`
/// (no `NEEDED libs.so`) but keeps `f` resolved for the plugin, leaving an
/// undefined weak `f` in the program, which crashes with SIGSEGV when
/// `a()` calls it.
/// Likely: crates/bald-link-lto/src/lib.rs (the GNU as-needed query after
/// archive selection drops the library after the plugin resolution was
/// taken from it) / crates/bald-undefined-references (checks skipping names a
/// dropped as-needed DSO defines).
#[test]
fn lto_reference_to_a_dropped_as_needed_library_is_still_undefined() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("lto-dropped-asneeded");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern int a(void);\nextern int f(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", a(), f ? f() : -1); return 0; }\n",
    );
    cc(&dir, "a", &["-flto", "-fPIC"], "extern int f(void);\nint a(void) { return f(); }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&dir), "ar");
    shared(&dir, "s", "int f(void) { return 100; }\n");
    let args = ["-flto", "-L.", "main.o", "-Wl,--as-needed", "-ls", "libA.a"];
    let link = |linker: &str| {
        Command::new("gcc")
            .arg(format!("-B{}", dir.join(linker).display()))
            .args(args)
            .args(["-o", &format!("{linker}.out")])
            .env("BALD_CACHE", "0")
            .current_dir(&dir)
            .output()
            .unwrap()
    };
    if gnu_ld().is_file() {
        let reference = link("ref");
        assert!(
            !reference.status.success()
                && String::from_utf8_lossy(&reference.stderr).contains("undefined reference to `f'"),
            "GNU ld 2.44 reference changed"
        );
    }
    let bald = link("bald");
    if bald.status.success() {
        let run = Command::new(dir.join("bald.out")).env("LD_LIBRARY_PATH", &dir).output().unwrap();
        panic!("bald linked a program with `f` unresolved (no NEEDED libs.so); it exits with {:?}", run.status);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a program linking
/// `libcore.a -Wl,--start-group -lplugin libextra.a -Wl,--end-group`, the
/// shared library and a later group archive both defining a helper, with
/// `--as-needed` as Ubuntu's gcc passes by default; round-19 cache fuzzer
/// seed 1257, reduced).
///
/// GNU ld keeps an `--as-needed` library that satisfies an undefined
/// reference when it is read, even if a later archive member then
/// overrides that definition. With `main.o libL0.a --as-needed
/// --start-group -ls0 libL1.a --end-group`, `libL0.a(a00.o)` calling `f3`,
/// `libs0.so` defining `f3` (and having a constructor), and `libL1.a(a10.o)`
/// defining `f3` and `m_a10` (which `main.o` calls): `f3` is undefined when
/// `libs0.so` is read, so GNU ld 2.44 records `NEEDED libs0.so`, exports
/// `f3`, and the program prints `ctor s0` before its output. bald's GNU
/// personality drops `libs0.so` (no `NEEDED`, the library's constructor
/// never runs). Without the group (`libL0.a -ls0 libL1.a`) bald agrees,
/// so the first-read decision is lost only on the group path.
/// Likely: crates/bald-resolve-extract/src/group_libraries.rs
/// (`Libraries::new`/`at_read_with_kept` first-read proofs) /
/// crates/bald-resolve-extract/src/engine.rs (the activation replay that
/// "keeps first-read decisions" for ungrouped libraries).
#[test]
fn group_first_read_need_survives_a_later_overriding_member() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("group-first-read-override");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *f2(void);\nextern long m_a10(void);\n\
         int main(void) { printf(\"%s %ld\\n\", f2(), m_a10()); return 0; }\n",
    );
    cc(&dir, "a00", &["-fPIC"], "extern const char *f3(void);\nconst char *f2(void) { return f3(); }\n");
    cc(&dir, "a10", &["-fPIC"], "const char *f3(void) { return \"a10\"; }\nlong m_a10(void) { return 194; }\n");
    ok(Command::new("ar").args(["rcs", "libL0.a", "a00.o"]).current_dir(&dir), "ar");
    ok(Command::new("ar").args(["rcs", "libL1.a", "a10.o"]).current_dir(&dir), "ar");
    shared(
        &dir,
        "s0",
        "#include <stdio.h>\nconst char *f3(void) { return \"s0\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor s0\"); }\n",
    );
    let args =
        ["-L.", "main.o", "libL0.a", "-Wl,--as-needed", "-Wl,--start-group", "-ls0", "libL1.a", "-Wl,--end-group"];
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("ctor s0\na10 194\n"), "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out"), ["libs0.so"], "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let bald_needed = needed(&dir, "bald.out");
    assert_eq!(
        (bald.as_deref(), bald_needed.as_slice()),
        (Ok("ctor s0\na10 194\n"), &["libs0.so".to_owned()][..]),
        "libs0.so satisfied `f3` when it was read"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a program whose link line
/// repeats a shared library inside a `--start-group`, as generated link
/// lines and pkg-config output often do, with `--as-needed` as Ubuntu's
/// gcc passes by default; round-19 command-line permutation fuzzer seed
/// 688, reduced).
///
/// GNU ld places an `--as-needed` library's `DT_NEEDED` entry at the input
/// that first finds it needed. With `main.o --as-needed --start-group -lp
/// -lq libA.a -lp --end-group`, `libA.a(a.o)` calling `f` (in `libp.so`) and
/// `s` (in `libq.so`) and both libraries defining `who`, which `main.o`
/// references weakly: neither library is needed at its first read; the
/// second `-lp`, still in the first pass, keeps `libp.so`, and the rescan
/// then keeps `libq.so` at its first listing. GNU ld 2.44 writes
/// `NEEDED libq.so` before `NEEDED libp.so`, so the dynamic loader binds
/// `who` to `libq.so` and the program prints `3 q` (constructors also run
/// in that order). bald's GNU personality records `libp.so` at its first
/// listing (`NEEDED libp.so, libq.so`) and the program prints `3 p`.
/// Outside a group (`-lp -lq libA.a -lp`) bald agrees; when the second
/// listing follows the group, GNU and bald both use the first listing.
/// Likely: crates/bald-resolve-extract/src/group_libraries.rs (`passes`
/// keyed per input without distinguishing repeated listings of one DSO) /
/// the DT_NEEDED ordering in crates/bald-dynamic-library.
#[test]
fn repeated_group_library_is_needed_at_the_listing_that_kept_it() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("group-repeated-library");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int a(void);\nextern const char *who(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %s\\n\", a(), who ? who() : \"none\"); return 0; }\n",
    );
    cc(&dir, "a", &["-fPIC"], "extern int f(void);\nextern int s(void);\nint a(void) { return f() + s(); }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "a.o"]).current_dir(&dir), "ar");
    shared(&dir, "p", "int f(void) { return 1; }\nconst char *who(void) { return \"p\"; }\n");
    shared(&dir, "q", "int s(void) { return 2; }\nconst char *who(void) { return \"q\"; }\n");
    let args =
        ["-L.", "main.o", "-Wl,--as-needed", "-Wl,--start-group", "-lp", "-lq", "libA.a", "-lp", "-Wl,--end-group"];
    let order = |file: &str| {
        let out = ok(Command::new("readelf").args(["-dW", file]).current_dir(&dir), "readelf -d");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.contains("(NEEDED)"))
            .filter_map(|line| line.split('[').nth(1).map(|name| name.trim_end_matches(']').to_owned()))
            .filter(|name| name == "libp.so" || name == "libq.so")
            .collect::<Vec<_>>()
    };
    if gnu_ld().is_file() {
        let reference = gcc_link_and_run(&dir, "ref", &args);
        assert_eq!(reference.as_deref(), Ok("3 q\n"), "GNU ld 2.44 reference changed");
        assert_eq!(order("ref.out"), ["libq.so", "libp.so"], "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let bald_order = order("bald.out");
    assert_eq!(
        (bald.as_deref(), bald_order.as_slice()),
        (Ok("3 q\n"), &["libq.so".to_owned(), "libp.so".to_owned()][..]),
        "libp.so is needed at its second listing, after libq.so"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
