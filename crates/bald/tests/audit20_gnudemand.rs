#![cfg(target_os = "linux")]
//! Round-20 audit: GNU-personality library demand beyond round 19's
//! `--as-needed`/group cases: push/pop-state, -Bstatic/-Bdynamic,
//! copy-dt-needed, rpath-link chains, linker-script INPUT/GROUP/AS_NEEDED,
//! `-l:`, versioned references and weak references, on x86-64, i386,
//! AArch64 and RISC-V, against GNU ld 2.44.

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
    let dir = std::env::temp_dir().join(format!("bald-audit20-gnudemand-{name}-{}", std::process::id()));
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

/// Write `dir/<stem>.c` and compile it with `gcc -O1 -fPIC <flags> -c`.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .args(["-O1", "-fPIC"])
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link `args` with `gcc -B<dir>/<linker>` into `<linker>.out`.
fn gcc_link(dir: &Path, linker: &str, args: &[&str]) -> Output {
    Command::new("gcc")
        .arg(format!("-B{}", dir.join(linker).display()))
        .args(args)
        .args(["-o", &format!("{linker}.out")])
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap()
}

/// Link and run `<linker>.out` with `LD_LIBRARY_PATH=<dir>`; return stdout.
fn link_and_run(dir: &Path, linker: &str, args: &[&str]) -> String {
    let link = gcc_link(dir, linker, args);
    assert!(link.status.success(), "{linker} link failed: {}", String::from_utf8_lossy(&link.stderr));
    let run = Command::new(dir.join(format!("{linker}.out"))).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "{linker} program failed: {}", String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).into_owned()
}

/// The DT_NEEDED names of `file` that start with `prefix`.
fn needed(dir: &Path, file: &str, prefix: &str) -> Vec<String> {
    let out = ok(Command::new("readelf").args(["-dW", file]).current_dir(dir), "readelf -d");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).map(|name| name.trim_end_matches(']').to_owned()))
        .filter(|name| name.starts_with(prefix))
        .collect()
}

/// Severity: runtime. Input: compiler-generated (a program pinning a
/// versioned import with `.symver`, as code that targets an older glibc
/// does with `memcpy@GLIBC_2.2.5`, and linking a later object or archive
/// that defines the same name, with `--as-needed` as Ubuntu's gcc passes
/// by default; round-20 demand fuzzer seed 1091 on i386, reduced; the same
/// on x86-64).
///
/// GNU ld keeps an `--as-needed` library that satisfies an undefined
/// reference when it is read, and a later regular definition does not undo
/// that. With `main.o --as-needed -lL1 a0.o`, `main.o` calling `f4@L1_1`
/// (`__asm__(".symver f4,f4@L1_1")`), `libL1.so` defining `f4@@L1_1` (and
/// having a constructor), and `a0.o` defining `f4`: GNU ld 2.44 records
/// `NEEDED libL1.so`, exports `f4`, and the program prints `ctor L1` before
/// `a0`. bald's GNU personality drops `libL1.so` (no `NEEDED`, the
/// constructor never runs, `f4` is not exported). With an unversioned
/// reference (`extern const char *f4(void);` alone) bald agrees with GNU
/// ld, and round 19's `group_first_read_need_survives_a_later_overriding_member`
/// needs a group; this case has none, so the versioned name's first-read
/// need is what gets lost.
/// Likely: crates/bald-layout-dyn-select/src/selection.rs (as-needed demand
/// for `name@VER` references against a later regular `name` definition).
#[test]
fn as_needed_library_answering_a_versioned_reference_stays_needed_after_a_later_definition() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("versioned-first-read");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *f4(void);\n__asm__(\".symver f4,f4@L1_1\");\n\
         int main(void) { printf(\"%s\\n\", f4()); return 0; }\n",
    );
    cc(
        &dir,
        "l1",
        &[],
        "#include <stdio.h>\nconst char *f4(void) { return \"L1\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor L1\"); }\n",
    );
    cc(&dir, "a0", &[], "const char *f4(void) { return \"a0\"; }\n");
    std::fs::write(dir.join("l1.map"), "L1_1 { global: *; };\n").unwrap();
    ok(
        Command::new("gcc")
            .args(["-shared", "l1.o", "-o", "libL1.so", "-Wl,-soname,libL1.so", "-Wl,--version-script=l1.map"])
            .current_dir(&dir),
        "gcc -shared",
    );
    let args = ["-L.", "main.o", "-Wl,--as-needed", "-lL1", "a0.o", "-Wl,--no-as-needed"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "ctor L1\na0\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL1.so"], "GNU ld 2.44 reference changed");
    }
    let bald = link_and_run(&dir, "bald", &args);
    let bald_needed = needed(&dir, "bald.out", "libL");
    assert_eq!(
        (bald.as_str(), bald_needed.as_slice()),
        ("ctor L1\na0\n", &["libL1.so".to_owned()][..]),
        "libL1.so answered `f4@L1_1` when it was read"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a program pinning
/// `f0@L0_1` with `.symver` while an archive member it pulls in calls plain
/// `f0`, and an earlier `--as-needed` library defining `f0@@L2_1`; round-20
/// demand fuzzer seed 2065 on riscv64, reduced; the same on x86-64).
///
/// A reference to `name@VER` binds only to a definition of that version.
/// With `main.o --as-needed -lL2 -lL0 libA.a`, `main.o` calling `f0@L0_1`
/// and `f5`, `libA.a(a1.o)` defining `f5` and calling `f0`, `libL2.so`
/// defining `f0@@L2_1` and `libL0.so` defining `f0@@L0_1`: GNU ld 2.44
/// imports `f0@L0_1` from `libL0.so` (`NEEDED libL0.so`) and the program
/// prints `L0 L0`. bald's GNU personality imports `f0@L2_1` from
/// `libL2.so` (`NEEDED libL2.so`, no `libL0.so`), so the call `main.o`
/// pinned to version `L0_1` runs `libL2.so`'s `f0` and the program prints
/// `L2 L2`. Without the archive member's unversioned `f0` reference bald
/// imports `f0@L0_1` correctly. Possibly the same unversioned-spelling
/// merge as
/// `as_needed_library_answering_a_versioned_reference_stays_needed_after_a_later_definition`,
/// but here the binding itself picks a definition of the wrong version.
/// Likely: crates/bald-layout-dyn-select/src/selection.rs /
/// crates/bald-resolve-symver (merging a `name@VER` reference with a later
/// plain `name` reference before DSO binding).
#[test]
fn versioned_reference_binds_the_named_version_beside_a_later_plain_reference() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("versioned-plain-merge");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *f0(void);\nextern const char *f5(void);\n\
         __asm__(\".symver f0,f0@L0_1\");\n\
         int main(void) { printf(\"%s %s\\n\", f0(), f5()); return 0; }\n",
    );
    cc(&dir, "a1", &[], "extern const char *f0(void);\nconst char *f5(void) { return f0(); }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "a1.o"]).current_dir(&dir), "ar");
    for name in ["L0", "L2"] {
        cc(&dir, name, &[], &format!("const char *f0(void) {{ return \"{name}\"; }}\n"));
        std::fs::write(dir.join(format!("{name}.map")), format!("{name}_1 {{ global: *; }};\n")).unwrap();
        ok(
            Command::new("gcc")
                .args(["-shared", &format!("{name}.o"), "-o", &format!("lib{name}.so")])
                .arg(format!("-Wl,-soname,lib{name}.so"))
                .arg(format!("-Wl,--version-script={name}.map"))
                .current_dir(&dir),
            "gcc -shared",
        );
    }
    let args = ["-L.", "main.o", "-Wl,--as-needed", "-lL2", "-lL0", "-lA", "-Wl,--no-as-needed"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "L0 L0\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL0.so"], "GNU ld 2.44 reference changed");
    }
    let bald = link_and_run(&dir, "bald", &args);
    let bald_needed = needed(&dir, "bald.out", "libL");
    assert_eq!(
        (bald.as_str(), bald_needed.as_slice()),
        ("L0 L0\n", &["libL0.so".to_owned()][..]),
        "`f0@L0_1` binds to libL0.so's f0@@L0_1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Write `dir/<stem>.c`, compile it, and link `lib<stem>.so` with
/// `-soname lib<stem>.so`.
fn shared(dir: &Path, stem: &str, source: &str) {
    cc(dir, stem, &[], source);
    ok(
        Command::new("gcc")
            .args(["-shared", &format!("{stem}.o"), "-o", &format!("lib{stem}.so")])
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .current_dir(dir),
        "gcc -shared",
    );
}

/// Severity: rejection. Input: compiler-generated (a `--start-group` of a
/// static library with a weak fallback, an optional `--as-needed` shared
/// library exporting the same function, and a `--no-as-needed` plugin
/// library that calls it, the last reached through an `INPUT ( -lL0 )`
/// linker script in the fuzzed case; round-20 demand fuzzer seed 5594 on
/// riscv64, reduced; the same on x86-64).
///
/// GNU ld rescans a group's members in command-line order, so a group
/// archive before an `--as-needed` library answers a needed library's
/// reference on the rescan before that library is reconsidered. With
/// `main.o --start-group libA.a --as-needed -lL3 --no-as-needed -lL0
/// --end-group`, `libA.a(a0.o)` defining a weak `f5` (and a constructor),
/// `libL3.so` defining `f5` and calling `f0` (defined nowhere) and
/// `libL0.so` calling `f5`: nothing needs `libL3.so` when it is read, the
/// rescan extracts `a0.o` for `libL0.so`'s `f5`, and `libL3.so` stays out.
/// GNU ld 2.44 links (`NEEDED libL0.so` only) and the program prints
/// `ctor a0`. bald's GNU personality keeps `libL3.so` for `f5` instead of
/// extracting `a0.o` and refuses the link: "./libL3.so: undefined reference
/// to `f0'" (with `--allow-shlib-undefined` it records `NEEDED libL3.so`
/// and `a0.o` is never linked). Without `-lL3` in the group bald extracts
/// `a0.o` like GNU ld, so it is the not-yet-needed library's definition
/// that wins over the earlier group archive (round 19's
/// `group_rescan_extracts_members_an_as_needed_library_references` covers
/// an as-needed referrer with no competing library).
/// The same when the archive follows the library in the group (seed 11254
/// on AArch64): with `main.o --start-group -lL3 -lL4 libA.a --end-group`,
/// `main.o` referencing `f4` weakly and calling `f0` (in `libL4.so`, which
/// calls `f4`), `libL3.so` defining `f4` and `libA.a(a0.o)` a weak `f4`,
/// GNU ld extracts `a0.o` in the first pass and leaves `libL3.so` out
/// (`ctor a0`, `a0 a0`); bald keeps `libL3.so` on the rescan (`NEEDED
/// libL3.so`, `L3 L3`, `a0.o` never linked). This is the archive-member
/// counterpart of round 19's
/// `group_rescan_does_not_keep_a_library_whose_symbol_an_earlier_pass_resolved`,
/// which de56b2627 repaired for a shared-library provider only.
/// Likely: crates/bald-resolve-extract/src/group_libraries.rs
/// (`Libraries::update`: a member extracted before the library's rescan
/// position does not count as defining the name) /
/// crates/bald-resolve-extract-demand.
#[test]
fn group_rescan_extracts_an_earlier_archive_member_before_keeping_an_as_needed_library() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("group-archive-before-library");
    cc(&dir, "main", &[], "int main(void) { return 0; }\n");
    cc(
        &dir,
        "a0",
        &[],
        "#include <stdio.h>\n__attribute__((weak)) const char *f5(void) { return \"a0\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor a0\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a0.o"]).current_dir(&dir), "ar");
    shared(
        &dir,
        "L3",
        "extern const char *f0(void);\nconst char *f5(void) { return \"L3\"; }\n\
         const char *m_L3(void) { return f0(); }\n",
    );
    shared(&dir, "L0", "extern const char *f5(void);\nconst char *m_L0(void) { return f5(); }\n");
    let args = [
        "-L.",
        "main.o",
        "-Wl,--start-group",
        "-lA",
        "-Wl,--as-needed",
        "-lL3",
        "-Wl,--no-as-needed",
        "-lL0",
        "-Wl,--end-group",
    ];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "ctor a0\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL0.so"], "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link(&dir, "bald", &args);
    assert!(
        bald.status.success(),
        "the group rescan extracts libA.a(a0.o) for libL0.so's `f5`, so libL3.so stays out: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
    let bald_run = link_and_run(&dir, "bald", &args);
    assert_eq!(
        (bald_run.as_str(), needed(&dir, "bald.out", "libL").as_slice()),
        ("ctor a0\n", &["libL0.so".to_owned()][..])
    );
    // The archive after the library: a first-pass member, then the rescan.
    cc(
        &dir,
        "main2",
        &[],
        "#include <stdio.h>\nextern const char *f4(void) __attribute__((weak));\n\
         extern const char *f0(void);\n\
         int main(void) { printf(\"%s %s\\n\", f4 ? f4() : \"none\", f0()); return 0; }\n",
    );
    cc(
        &dir,
        "b0",
        &[],
        "#include <stdio.h>\n__attribute__((weak)) const char *f4(void) { return \"a0\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor a0\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libB.a", "b0.o"]).current_dir(&dir), "ar");
    shared(&dir, "L5", "const char *f4(void) { return \"L3\"; }\n");
    shared(&dir, "L4", "extern const char *f4(void);\nconst char *f0(void) { return f4(); }\n");
    let args = ["-L.", "main2.o", "-Wl,--as-needed", "-Wl,--start-group", "-lL5", "-lL4", "-lB", "-Wl,--end-group"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "ctor a0\na0 a0\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL4.so"], "GNU ld 2.44 reference changed");
    }
    let bald_run = link_and_run(&dir, "bald", &args);
    assert_eq!(
        (bald_run.as_str(), needed(&dir, "bald.out", "libL").as_slice()),
        ("ctor a0\na0 a0\n", &["libL4.so".to_owned()][..]),
        "libB.a(b0.o) defined `f4` in the first pass, so the rescan leaves libL5.so out"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (a shared library linked
/// with `-Wl,--no-undefined`, as Meson's default `b_lundef` passes, from
/// its objects, a static library and then a shared library that has
/// undefined references of its own; round-20 demand fuzzer seed 8687 on
/// AArch64, reduced; the same on x86-64 and with `-z defs`).
///
/// GNU ld scans an archive only at its position, and `--no-undefined`
/// (`-z defs`) checks only the output's own references, not a linked
/// shared library's. With `gcc -shared -Wl,--no-undefined main.o libA.a
/// -Wl,--no-as-needed -lL1`, `libL1.so` calling `f4` and `libA.a(a0.o)`
/// defining `f4` and calling `f5` (defined nowhere): GNU ld 2.44 leaves
/// `a0.o` out and links (`f4` stays `libL1.so`'s undefined reference).
/// bald's GNU personality extracts `a0.o` backwards for `libL1.so`'s
/// reference and then refuses the link: "undefined symbol: f5 >>>
/// referenced by ./libA.a(a0.o)". When the member has no undefined
/// references the link succeeds but the library gains the member, its
/// constructor and an exported `f4` that GNU ld's output does not have.
/// The documented lenient backward extraction applies only where GNU ld
/// would report the name undefined, which it does not for a shared
/// library's reference under `--no-undefined`; in executables (which check
/// shared libraries' references) bald already skips this extraction
/// unless the check is on.
/// Likely: crates/bald-elf-prepare/src/lib.rs (`skip_backward_from_dsos` is
/// computed only for non-shared outputs, so `-shared --no-undefined`
/// lets DSO references extract earlier archive members although
/// `checks_shlib_undefined()` is false).
#[test]
fn no_undefined_shared_library_does_not_extract_an_earlier_member_for_a_dso_reference() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("no-undefined-backward-dso");
    cc(&dir, "main", &[], "int run_main(void) { return 0; }\n");
    cc(
        &dir,
        "a0",
        &[],
        "extern const char *f5(void);\nconst char *f4(void) { return \"a0\"; }\n\
         const char *m_a0(void) { return f5(); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a0.o"]).current_dir(&dir), "ar");
    shared(&dir, "L1", "extern const char *f4(void);\nconst char *m_L1(void) { return f4(); }\n");
    let args = ["-shared", "-L.", "-Wl,--no-undefined", "main.o", "-lA", "-Wl,--no-as-needed", "-lL1"];
    if gnu_ld().is_file() {
        let reference = gcc_link(&dir, "ref", &args);
        assert!(
            reference.status.success(),
            "GNU ld 2.44 reference changed: {}",
            String::from_utf8_lossy(&reference.stderr)
        );
    }
    let bald = gcc_link(&dir, "bald", &args);
    assert!(
        bald.status.success(),
        "libL1.so's reference to `f4` extracts nothing from the earlier libA.a: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert_eq!(needed(&dir, "bald.out", "libL"), ["libL1.so"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a program linked with a
/// pkg-config-style line `-lL3 -lL0 libA.a` where `libL0.so` is also
/// `libL3.so`'s DT_NEEDED dependency, a static library provides the same
/// function, and `--as-needed` is on as Ubuntu's gcc passes by default;
/// round-20 demand fuzzer seed 9705 on i386, reduced; the same on x86-64).
///
/// GNU ld does not keep an `--as-needed` library for a needed library's
/// reference when that library already lists it in DT_NEEDED, and a
/// dropped library's definitions leave the link: the name stays undefined
/// when the next archive is scanned and extracts its provider. With
/// `main.o --as-needed -lL3 -lL0 libA.a`, `main.o` calling `f4` (in
/// `libL3.so`, which needs `libL0.so` and calls `f2`) and `f5`,
/// `libL0.so` defining `f2`, and `libA.a` holding `a0.o` (strong `f2`, a
/// constructor) and `a1.o` (`f5` and a weak `f2`): GNU ld 2.44 drops
/// `libL0.so`, extracts both members, exports `a0.o`'s strong `f2`, and the
/// program prints `ctor a0`, `ctor a1` and then `a0` for `libL3.so`'s
/// call to `f2`. bald's GNU personality also leaves `libL0.so` out of
/// DT_NEEDED but lets its `f2` count as defined when `libA.a` is scanned:
/// it extracts only `a1.o`, exports the weak `f2`, and the program prints
/// `ctor a1` and `a1`. Without `-lL0` on the line (found through the
/// DT_NEEDED entry alone) bald agrees with GNU ld.
/// Likely: crates/bald-resolve-extract-demand (a dropped `--as-needed`
/// library that a kept one names in DT_NEEDED counted as a definition
/// before the following archive).
#[test]
fn dropped_as_needed_dependency_does_not_shadow_a_later_archive_member() {
    if !have(&["gcc", "ar", "readelf"]) {
        return;
    }
    let dir = scratch("dropped-dependency-shadow");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *f4(void);\nextern const char *f5(void);\n\
         int main(void) { printf(\"%s %s\\n\", f4(), f5()); return 0; }\n",
    );
    cc(
        &dir,
        "a0",
        &[],
        "#include <stdio.h>\nconst char *f2(void) { return \"a0\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor a0\"); }\n",
    );
    cc(
        &dir,
        "a1",
        &[],
        "#include <stdio.h>\nconst char *f5(void) { return \"a1\"; }\n\
         __attribute__((weak)) const char *f2(void) { return \"a1\"; }\n\
         __attribute__((constructor)) static void k(void) { puts(\"ctor a1\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libA.a", "a0.o", "a1.o"]).current_dir(&dir), "ar");
    shared(&dir, "L0", "const char *f2(void) { return \"L0\"; }\n");
    cc(&dir, "L3", &[], "extern const char *f2(void);\nconst char *f4(void) { return f2(); }\n");
    ok(
        Command::new("gcc")
            .args(["-shared", "L3.o", "-o", "libL3.so", "-Wl,-soname,libL3.so", "-L.", "-lL0"])
            .current_dir(&dir),
        "gcc -shared",
    );
    let args = ["-L.", "main.o", "-Wl,--as-needed", "-lL3", "-lL0", "-lA", "-Wl,--no-as-needed"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "ctor a0\nctor a1\na0 a1\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL3.so"], "GNU ld 2.44 reference changed");
    }
    assert_eq!(
        link_and_run(&dir, "bald", &args),
        "ctor a0\nctor a1\na0 a1\n",
        "the dropped libL0.so leaves `f2` undefined for libA.a, which extracts a0.o"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` program
/// whose link line repeats a shared library, `-lL1 -lL3 -lL1`, as
/// generated and pkg-config link lines often do, with `--as-needed` as
/// Ubuntu's gcc passes by default; round-20 demand fuzzer seed 11424 on
/// x86-64 through nested `GROUP`/`INPUT ( AS_NEEDED ( ... ) )` scripts,
/// reduced).
///
/// GNU ld places an `--as-needed` library's `DT_NEEDED` entry at the
/// listing that first finds it needed, also in an LTO link. With `gcc -flto
/// main.o --as-needed -lL1 -lL3 -lL1`, the IR `main.o` calling `f0` (in
/// `libL3.so`, which calls `f3`, only in `libL1.so`) and referencing `f1`
/// (in both libraries) weakly: `libL1.so` is not needed at its first
/// listing and is kept at the second for `libL3.so`'s `f3`, so GNU ld 2.44
/// writes `NEEDED libL3.so` before `NEEDED libL1.so`, `f1` binds to
/// `libL3.so` at run time and the program prints `L3 L1f3`. bald's GNU
/// personality records `libL1.so` at its first listing (`NEEDED libL1.so,
/// libL3.so`) and the program prints `L1 L1f3`. Without `-flto` bald
/// agrees (round 19's `repeated_group_library_is_needed_at_the_listing_that_kept_it`,
/// repaired, covers the group form of the non-LTO path), so the LTO
/// post-plugin pass loses the listing.
/// Likely: crates/bald-link-lto/src/lib.rs (GNU `as_needed_libraries_
/// demanded` after the plugin keyed by library, not by listing) /
/// crates/bald-dynamic-library (DT_NEEDED order).
#[test]
fn lto_repeated_as_needed_library_is_needed_at_the_listing_that_kept_it() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("lto-repeated-listing");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern const char *f1(void) __attribute__((weak));\n\
         extern const char *f0(void);\n\
         int main(void) { printf(\"%s %s\\n\", f1 ? f1() : \"none\", f0()); return 0; }\n",
    );
    if !std::fs::read(dir.join("main.o")).unwrap().windows(13).any(|w| w == b".gnu.lto_main") {
        eprintln!("skipping: gcc -flto produced no IR");
        return;
    }
    shared(&dir, "L1", "const char *f1(void) { return \"L1\"; }\nconst char *f3(void) { return \"L1f3\"; }\n");
    shared(
        &dir,
        "L3",
        "extern const char *f3(void);\nconst char *f1(void) { return \"L3\"; }\n\
         const char *f0(void) { return f3(); }\n",
    );
    let args = ["-flto", "-L.", "main.o", "-Wl,--as-needed", "-lL1", "-lL3", "-lL1", "-Wl,--no-as-needed"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "L3 L1f3\n", "GNU ld 2.44 reference changed");
        assert_eq!(needed(&dir, "ref.out", "libL"), ["libL3.so", "libL1.so"], "GNU ld 2.44 reference changed");
    }
    let bald = link_and_run(&dir, "bald", &args);
    let bald_needed = needed(&dir, "bald.out", "libL");
    assert_eq!(
        (bald.as_str(), bald_needed.as_slice()),
        ("L3 L1f3\n", &["libL3.so".to_owned(), "libL1.so".to_owned()][..]),
        "libL1.so is needed at its second listing, after libL3.so"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (`g++ -flto` hello world
/// with `<iostream>`; reduced to `gcc -flto` calling one function of a
/// versioned shared library; round-20 demand fuzzer seeds 13012, 13071,
/// 13107, 13111 and 13209 on x86-64, all after the round-19 repairs).
///
/// An IR reference to a symbol a later `--as-needed` shared library
/// defines at a version (`f4@@L2_1`, as libstdc++'s `GLIBCXX_*` symbols
/// are) binds to that library. With `gcc -flto main.o --as-needed -lL2`,
/// the IR `main.o` calling `f4`: GNU ld 2.44 links (`NEEDED libL2.so`) and
/// the program prints `L2`; `g++ -flto` on a hello world links too. bald's
/// GNU personality refuses both: "undefined symbol: f4 (strong reference
/// from claimed IR)" (for hello world, `std::operator<<`). Unversioned
/// libraries and `--no-as-needed` link. A regression in
/// b8fa2b69c..5d3a956bb: round-20 fuzzing with the same generator before
/// the repairs linked these shapes.
/// Likely: 19106a08a "Preserve archive and shared-library binding across
/// ELF LTO" (crates/bald-link-lto: the post-plugin as-needed query does not
/// match an unversioned IR name against the library's `name@@VER`).
#[test]
fn lto_reference_binds_a_versioned_as_needed_library() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("lto-versioned-library");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern const char *f4(void);\nint main(void) { puts(f4()); return 0; }\n",
    );
    if !std::fs::read(dir.join("main.o")).unwrap().windows(13).any(|w| w == b".gnu.lto_main") {
        eprintln!("skipping: gcc -flto produced no IR");
        return;
    }
    cc(&dir, "l2", &[], "const char *f4(void) { return \"L2\"; }\n");
    std::fs::write(dir.join("l2.map"), "L2_1 { global: *; };\n").unwrap();
    ok(
        Command::new("gcc")
            .args(["-shared", "l2.o", "-o", "libL2.so", "-Wl,-soname,libL2.so", "-Wl,--version-script=l2.map"])
            .current_dir(&dir),
        "gcc -shared",
    );
    let args = ["-flto", "-L.", "main.o", "-Wl,--as-needed", "-lL2", "-Wl,--no-as-needed"];
    if gnu_ld().is_file() {
        assert_eq!(link_and_run(&dir, "ref", &args), "L2\n", "GNU ld 2.44 reference changed");
    }
    let bald = gcc_link(&dir, "bald", &args);
    assert!(
        bald.status.success(),
        "the IR reference binds libL2.so's f4@@L2_1: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
    assert_eq!(link_and_run(&dir, "bald", &args), "L2\n");
    assert_eq!(needed(&dir, "bald.out", "libL"), ["libL2.so"]);
    let _ = std::fs::remove_dir_all(&dir);
}
