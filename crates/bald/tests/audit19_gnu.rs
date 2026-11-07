#![cfg(target_os = "linux")]
//! Round-19 audit: GNU-personality resolution, LTO and partial links after
//! the round-18 repair batch and the demand/liveness cache rewrites, found by
//! re-running the round-14..18 GNU differential fuzzers against GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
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

fn have_gcc_lto() -> bool {
    static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let ok = *PROBE.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("bald-audit19-gnu-probe-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("p.c"), "int main(void) { return 0; }\n").unwrap();
        let ok = Command::new("gcc")
            .args(["-flto", "-c", "p.c", "-o", "p.o"])
            .current_dir(&dir)
            .output()
            .is_ok_and(|out| out.status.success());
        let _ = std::fs::remove_dir_all(&dir);
        ok
    });
    if !ok {
        eprintln!("skipping: gcc -flto unavailable");
    }
    ok
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and, when
/// GNU ld 2.44 is installed, `ref/ld`, for `gcc -B` (and `ld.bfd` for clang).
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit19-gnu-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bald")).unwrap();
    // `clang -fuse-ld=bfd` looks for `ld.bfd`, `gcc` for `ld`.
    for name in ["ld", "ld.bfd"] {
        std::os::unix::fs::symlink(bald_executable(), dir.join("bald").join(name)).unwrap();
        if gnu_ld().is_file() {
            std::fs::create_dir_all(dir.join("ref")).unwrap();
            std::os::unix::fs::symlink(gnu_ld(), dir.join("ref").join(name)).unwrap();
        }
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
    driver_link_and_run(dir, "gcc", linker, args)
}

/// As [`gcc_link_and_run`], with `driver` (`clang` adds `-fuse-ld=bfd`).
fn driver_link_and_run(dir: &Path, driver: &str, linker: &str, args: &[&str]) -> Result<String, String> {
    let exe = format!("{linker}.out");
    let out = Command::new(driver)
        .arg(format!("-B{}/", dir.join(linker).display()))
        .args(if driver == "clang" { &["-fuse-ld=bfd"][..] } else { &[][..] })
        .args(["-O2", "-o", &exe])
        .args(args)
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    let run = Command::new(dir.join(&exe)).current_dir(dir).output().unwrap();
    Ok(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// Severity: rejection. Input: compiler-generated (`gcc -flto` program with
/// a weak default `log_level`, linked as `main.o -llog app.o` where the
/// native static library also carries a weak default and the later native
/// `app.o` overrides both; round-19 re-run of the round-17 GNU resolution
/// fuzzer, seed 5037, which agreed with GNU ld in round 17).
///
/// GNU ld scans `liblog.a` again after the plugin has added its objects, but
/// it consults the complete symbol table: `log_level` is then defined by the
/// strong `app.o` (and was defined by the IR when the archive was first
/// scanned), so nothing is extracted, `liblog.a(log.o)` stays out and GNU ld
/// 2.44 prints `3`. bald extracts `log.o` on the post-plugin rescan for the
/// generated object's reference to the preempted IR definition, so its
/// `log_init` clashes with `app.o`'s: "duplicate symbol: log_init". With a
/// member that only adds a constructor, bald links but runs it (`ctor a10`);
/// with clang `-flto`/`-flto=thin` the same happens. Without the later
/// `app.o`, or with `app.o` before the archive, bald agrees.
/// Likely: crates/bald-resolve-extract-demand (`PluginRescan` treats a
/// reference to a preempted IR definition as undefined at the archive's
/// position, ignoring a later regular definition) — over-reach of the
/// round-17 `post_plugin_rescan_counts_references_of_a_claimed_member` repair.
#[test]
fn post_plugin_rescan_ignores_preempted_ir_definition_overridden_later() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("rescan-preempted");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\n__attribute__((weak)) int log_level = 1;\n\
         int main(void) { printf(\"%d\\n\", log_level); return 0; }\n",
    );
    cc(&dir, "log", &[], "__attribute__((weak)) int log_level = 2;\nint log_init(void) { return 0; }\n");
    cc(&dir, "app", &[], "int log_level = 3;\nint log_init(void) { return 1; }\n");
    ok(Command::new("ar").args(["rcs", "liblog.a", "log.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "liblog.a", "app.o"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("3\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("3\n"), "liblog.a(log.o) must not be extracted on the rescan");
}

/// Severity: rejection. Input: compiler-generated (an alias script
/// `hook_alias = hook;` given as an input file after the object that calls
/// `hook_alias`, as `gcc main.o aliases.ld -lhook libhook_static.a` puts it,
/// with `libhook.so` linked `--as-needed`, Ubuntu GCC's default).
///
/// GNU ld reads `hook` for the assignment when it opens the script; the
/// expression is not a regular reference, so `--as-needed` drops
/// `libhook.so` and its definition with it, and `hook` is still undefined
/// at `libhook_static.a`, which supplies it: GNU ld 2.44 prints `archive`.
/// bald refuses the link: "the assignment to `hook_alias`: linker script:
/// undefined symbol `hook` in a script expression". The round-17 repair
/// (`audit17_gnusweep::expression_read_does_not_settle_on_a_dropped_as_needed_library`,
/// script before `main.o`) passes, as do `--defsym=hook_alias=hook` after
/// `main.o` and the script after an object that does not reference
/// `hook_alias`; only a script whose target is already referenced fails.
/// Likely: crates/bald-resolve-extract-expressions (a script assignment to
/// an already-referenced name does not queue its expression read for the
/// archives after a dropped `--as-needed` library).
#[test]
fn script_read_after_its_referrer_extracts_past_a_dropped_as_needed_library() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("script-after-referrer");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *hook_alias(void);\nint main(void) { puts(hook_alias()); return 0; }\n",
    );
    cc(&dir, "shared", &["-fPIC"], "const char *hook(void) { return \"shared\"; }\n");
    cc(&dir, "member", &[], "const char *hook(void) { return \"archive\"; }\n");
    ok(Command::new("gcc").args(["-shared", "shared.o", "-o", "libhook.so"]).current_dir(&dir), "libhook.so");
    ok(Command::new("ar").args(["rcs", "libhook_static.a", "member.o"]).current_dir(&dir), "ar");
    std::fs::write(dir.join("alias.ld"), "hook_alias = hook;\n").unwrap();
    let args = ["main.o", "alias.ld", "-L.", "-Wl,--as-needed", "-lhook", "-Wl,--no-as-needed", "libhook_static.a"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("archive\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("archive\n"), "the dropped libhook.so must not settle `hook`");
}

/// Severity: rejection. Input: compiler-generated (a `clang -flto` program
/// linked against a static library built with `gcc -flto -ffat-lto-objects`,
/// as distributions build their static libraries for LTO; round-19 re-run
/// of the round-17 GNU resolution fuzzer, seed 5178, which agreed with GNU
/// ld in round 17).
///
/// `clang -flto` hands the linker only LLVMgold, which does not claim GCC
/// IR, so GNU ld extracts the fat member for the IR's reference and links
/// it from its machine code: `clang -fuse-ld=bfd -flto main.o libg.a`
/// prints `g0=fat` with GNU ld 2.44. bald refuses the link ("undefined
/// symbol: g0 (strong reference from claimed IR)"). With the fat object
/// given directly (`main.o g.o`), or with a native `main.o`, bald agrees.
/// When the fat member only holds a tentative definition before an LLVM IR
/// member defining the same variable, bald silently leaves it out instead
/// (its constructor does not run; fuzzer seed 200042).
/// Likely: crates/bald-resolve-extract / crates/bald-link-lto (a fat GCC IR
/// archive member selected for LLVM IR is treated as slim GCC IR, so neither
/// LLVMgold nor its machine code supplies it).
#[test]
fn clang_lto_links_a_gcc_fat_archive_member_from_machine_code() {
    if !have(&["gcc", "clang", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("clang-gcc-fat");
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nextern const char *g0(void);\nint main(void) { printf(\"g0=%s\\n\", g0()); return 0; }\n",
    )
    .unwrap();
    let clang = Command::new("clang").args(["-O2", "-flto", "-c", "main.c", "-o", "main.o"]).current_dir(&dir).output();
    if !clang.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang -flto unavailable");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    cc(&dir, "g", &["-flto", "-ffat-lto-objects"], "const char *g0(void) { return \"fat\"; }\n");
    ok(Command::new("ar").args(["rcs", "libg.a", "g.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "libg.a"];
    if gnu_ld().is_file() {
        assert_eq!(driver_link_and_run(&dir, "clang", "ref", &args).as_deref(), Ok("g0=fat\n"), "GNU ld 2.44");
    }
    let bald = driver_link_and_run(&dir, "clang", "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("g0=fat\n"), "libg.a(g.o) must link from its machine code");
}

/// Severity: runtime. Input: compiler-generated (legacy `-fcommon` C built
/// with `-flto`, linked against a static library holding a member with
/// another tentative definition before the member that initializes the
/// variable; round-19 re-run of the round-17 GNU resolution fuzzer, seed
/// 5110, which agreed with GNU ld in round 17).
///
/// A common symbol only extracts an archive member that really defines it:
/// GNU ld skips a member whose symbol is itself common. With `gcc -flto
/// main.o lib.a`, the IR `main.o` holding the common `v0` and `lib.a` being
/// `[a00.o (int v0; with a constructor), a11.o (int v0 = 195)]`, GNU ld 2.44
/// extracts only `a11.o` and prints `v0=195`. bald also extracts `a00.o`,
/// so its constructor runs (`ctor a00`); when that member also defines a
/// function the program defines, bald refuses the link with "duplicate
/// symbol" (fuzzer seed 200024). With a native `main.o`, with no
/// initialized definition after `a00.o`, or with `a11.o` first, bald agrees.
/// Likely: crates/bald-resolve-extract / crates/bald-resolve-extract-seeds
/// (the IR-common replay added for
/// `audit17_gnusweep::ir_common_extraction_continues_the_archive_walk`
/// treats the IR common as undefined while walking the archive, so a
/// tentative member satisfies it).
#[test]
fn ir_common_does_not_extract_a_tentative_archive_member() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("ir-common-tentative");
    cc(
        &dir,
        "main",
        &["-fcommon", "-flto"],
        "#include <stdio.h>\nint v0;\nint main(void) { printf(\"v0=%d\\n\", v0); return 0; }\n",
    );
    cc(
        &dir,
        "a00",
        &["-fcommon"],
        "#include <stdio.h>\nint v0;\n__attribute__((constructor)) static void c(void) { puts(\"ctor a00\"); }\n",
    );
    cc(&dir, "a11", &[], "int v0 = 195;\n");
    ok(Command::new("ar").args(["rcs", "lib.a", "a00.o", "a11.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "lib.a"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("v0=195\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("v0=195\n"), "lib.a(a00.o) must not be extracted for the IR common");
}

/// Severity: rejection. Input: compiler-generated (`gcc -flto` program
/// whose `main.o` tests an optional `f3` through a weak declaration and
/// whose later `use.o` calls it, linked as `main.o libfat.a use.o` with the
/// static library built `-flto -ffat-lto-objects`; round-19 re-run of the
/// round-17 `-r`/LTO fuzzer, seed 5131, still failing after the repair).
///
/// GNU ld scans `libfat.a` again after the plugin has added its objects and
/// loads the fat member from its machine code for `use.o`'s strong
/// reference: GNU ld 2.44 prints `7` and `use 7`. bald refuses the link
/// ("undefined symbol: f3 (strong reference from claimed IR)"). The repaired
/// `audit17_gnusweep::post_plugin_rescan_loads_a_fat_lto_member` (no earlier
/// reference) passes; only the earlier weak IR reference makes bald skip
/// the rescan. With a native `use.o`, or without the weak reference, bald
/// agrees.
/// Likely: crates/bald-resolve-extract (post-plugin rescan) /
/// crates/bald-resolve-extract-demand (the name's weak IR reference before
/// the archive is taken as its binding, so a later strong IR reference does
/// not request the fat member).
#[test]
fn post_plugin_rescan_loads_a_fat_member_after_an_earlier_weak_reference() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("rescan-fat-weak");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern int f3(void) __attribute__((weak));\nvoid use(void);\n\
         int main(void) { printf(\"%d\\n\", f3 ? f3() : -1); use(); return 0; }\n",
    );
    cc(
        &dir,
        "use",
        &["-flto"],
        "#include <stdio.h>\nextern int f3(void);\nvoid use(void) { printf(\"use %d\\n\", f3()); }\n",
    );
    cc(&dir, "fat", &["-flto", "-ffat-lto-objects"], "int f3(void) { return 7; }\n");
    ok(Command::new("ar").args(["rcs", "libfat.a", "fat.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "libfat.a", "use.o"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("7\nuse 7\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("7\nuse 7\n"), "the rescan must load libfat.a(fat.o)");
}

/// Severity: runtime. Input: compiler-generated (`-Wl,--defsym=api=impl`
/// before the objects, as `LDFLAGS` puts it, aliasing a function that an
/// `--as-needed` shared library also provides; Ubuntu GCC passes
/// `--as-needed` by default; round-19 GNU fuzzer seed 200242, reduced to
/// native objects).
///
/// GNU ld defines `api` from the `--defsym` before it opens the inputs, so
/// when the `--as-needed` `libapi.so` is loaded `api` is already defined and
/// no regular reference is left for it: the library is dropped. GNU ld 2.44
/// (and 2.42) prints `impl` with no `NEEDED libapi.so`, for a symbolic
/// (`api=impl`) or numeric `--defsym`, a script assignment before the
/// library (`main.o alias.ld -lapi`) and plain `ld` alike. bald keeps
/// `NEEDED libapi.so`, so the library is loaded and its constructor runs
/// (`ctor shared`), and exports `api`. With the `--defsym` after the library
/// both linkers keep it. Note that
/// `elf_backlog_dynamic::script_override_preserves_positional_as_needed_demand`
/// asserts bald's behaviour for `--as-needed --defsym=foo=2 main.o libA.so`,
/// which GNU ld 2.44 links without `NEEDED libA.so`.
/// Likely: crates/bald-resolve-extract-demand (as-needed demand counts the
/// object's reference to a name an earlier `--defsym`/assignment already
/// defines).
#[test]
fn earlier_defsym_definition_leaves_an_as_needed_library_unneeded() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("defsym-asneeded");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nconst char *impl(void) { return \"impl\"; }\nextern const char *api(void);\n\
         int main(void) { puts(api()); return 0; }\n",
    );
    cc(
        &dir,
        "shared",
        &["-fPIC"],
        "#include <stdio.h>\nconst char *api(void) { return \"shared\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor shared\"); }\n",
    );
    ok(Command::new("gcc").args(["-shared", "shared.o", "-o", "libapi.so"]).current_dir(&dir), "libapi.so");
    let args = ["-Wl,--defsym=api=impl", "main.o", "-L.", "-Wl,-rpath,.", "-Wl,--as-needed", "-lapi"];
    let needed = |linker: &str| {
        let out = ok(Command::new("readelf").args(["-dW", &format!("{linker}.out")]).current_dir(&dir), "readelf");
        String::from_utf8_lossy(&out.stdout).contains("libapi.so")
    };
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("impl\n"), "GNU ld 2.44");
        assert!(!needed("ref"), "GNU ld 2.44 drops libapi.so");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let bald_needed = bald.is_ok() && needed("bald");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("impl\n"), "libapi.so must not be loaded");
    assert!(!bald_needed, "libapi.so must not be NEEDED");
}

/// Severity: runtime. Input: compiler-generated (legacy `-fcommon` C built
/// with `-flto`, linked `-Wl,--exclude-libs=ALL` against a static library
/// member that also holds a tentative `int v1;` and against a shared
/// library that defines `v1`; round-19 re-run of the round-17 GNU
/// resolution fuzzer, seed 5415, which agreed with GNU ld in round 17).
///
/// The commons merge into the executable's own `v1`, which `--exclude-libs`
/// keeps out of `.dynsym` (the archive member contributed it): GNU ld 2.44
/// prints `v1=7 archive`. bald writes `v1` to `.dynsym` as a `GLOBAL HIDDEN
/// UND` symbol, so the loader resolves the program's accesses to address 0
/// of the image (reads give `0x464c457f`, the ELF magic) and the store
/// crashes the program (SIGSEGV). With a native `main.o` bald defines the
/// symbol (still exported as `HIDDEN`, but the program works); without the
/// shared library, or without `--exclude-libs`, bald agrees.
/// Likely: crates/bald-link-lto / crates/bald-elf-dynsym (the IR common
/// resolved against the shared library's definition after the plugin is
/// told it prevails, combined with the `--exclude-libs` hiding taken from
/// the archive's common, leaves an undefined hidden import).
#[test]
fn excluded_archive_common_beside_ir_common_and_dso_definition_stays_defined() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("exclude-libs-common");
    cc(
        &dir,
        "main",
        &["-fcommon", "-flto"],
        "#include <stdio.h>\nint v1;\nconst char *f3(void);\n\
         int main(void) { v1 = 7; printf(\"v1=%d %s\\n\", v1, f3()); return 0; }\n",
    );
    cc(&dir, "member", &["-fcommon"], "int v1;\nconst char *f3(void) { return \"archive\"; }\n");
    cc(&dir, "shared", &["-fPIC"], "int v1 = 163;\nint other(void) { return 0; }\n");
    ok(Command::new("ar").args(["rcs", "libA.a", "member.o"]).current_dir(&dir), "ar");
    ok(Command::new("gcc").args(["-shared", "shared.o", "-o", "libshared.so"]).current_dir(&dir), "libshared.so");
    let args = ["-flto", "-Wl,--exclude-libs=ALL", "main.o", "libA.a", "-L.", "-Wl,-rpath,.", "-lshared"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("v1=7 archive\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("v1=7 archive\n"), "v1 must stay the executable's own definition");
}

/// Severity: runtime. Input: compiler-generated (`gcc -flto libfoo.a main.o
/// -lfoo`: a static library listed before the objects, as a misordered
/// `LDFLAGS` puts it, and the shared build of the same library later;
/// round-19 re-run of the round-17 GNU resolution fuzzer, seed 5415).
///
/// Nothing is undefined when GNU ld scans `libfoo.a`, and the post-plugin
/// rescan only covers archives after the first claimed file, so `f3` binds
/// to `libfoo.so`, which follows the reference: GNU ld 2.44 prints
/// `f3=shared`. bald extracts `libfoo.a(a.o)` backwards and prints
/// `f3=archive` (keeping `NEEDED libfoo.so`). With a native `main.o` bald
/// agrees; the documented lenient backward extraction applies only when no
/// later input defines the name.
/// Likely: crates/bald-resolve-extract-demand / crates/bald-resolve-scan-order
/// (an IR reference counts as unresolved at archives before the IR file
/// although a later shared library defines it).
#[test]
fn ir_reference_binds_a_later_shared_library_not_an_earlier_archive() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("ir-backward");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern const char *f3(void);\nint main(void) { printf(\"f3=%s\\n\", f3()); return 0; }\n",
    );
    cc(&dir, "a", &[], "const char *f3(void) { return \"archive\"; }\n");
    cc(&dir, "s", &["-fPIC"], "const char *f3(void) { return \"shared\"; }\n");
    ok(Command::new("ar").args(["rcs", "libfoo.a", "a.o"]).current_dir(&dir), "ar");
    ok(Command::new("gcc").args(["-shared", "s.o", "-o", "libfoo.so"]).current_dir(&dir), "libfoo.so");
    let args = ["-flto", "libfoo.a", "main.o", "-L.", "-Wl,-rpath,.", "-lfoo"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("f3=shared\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("f3=shared\n"), "f3 must bind to libfoo.so");
}
