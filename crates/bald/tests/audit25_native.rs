#![cfg(target_os = "linux")]
//! Round-25 audit of ordinary (non-LTO) GNU links after the script-binding
//! and archive-chronology repair 5cfda7ca2: a native differential fuzzer
//! over archives, `--as-needed` DSOs, implicit/`INSERT`/`-T` scripts,
//! `--defsym`, `--wrap`, `-Bsymbolic` and version scripts against GNU ld
//! 2.44 (x86-64, i386, aarch64, riscv64).

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from)
}

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and `ref/ld` (GNU ld 2.44) for `gcc -B`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Option<Self> {
        if Command::new("gcc").arg("--version").output().is_err() {
            eprintln!("skipping: gcc missing");
            return None;
        }
        if !gnu_ld().is_file() {
            eprintln!("skipping: GNU ld 2.44 missing");
            return None;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for (sub, target) in [("bald", bald_executable()), ("ref", gnu_ld())] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            std::os::unix::fs::symlink(&target, dir.join(sub).join("ld")).unwrap();
        }
        Some(Self { _tmp: tmp, dir })
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn gcc(&self, args: &[&str]) {
        ok(Command::new("gcc").args(args).current_dir(&self.dir), "gcc");
    }

    /// Link with `gcc -B<linker>/` into `<linker>.out`.
    fn link(&self, linker: &str, args: &[&str]) -> Result<PathBuf, String> {
        let out = self.dir.join(format!("{linker}.out"));
        let result = Command::new("gcc")
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(args)
            .arg("-o")
            .arg(&out)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if result.status.success() { Ok(out) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
    }

    fn run(&self, linker: &str, args: &[&str]) -> Result<String, String> {
        let exe = self.link(linker, args)?;
        let result = Command::new(&exe).current_dir(&self.dir).output().unwrap();
        Ok(String::from_utf8_lossy(&result.stdout).into_owned())
    }
}

/// Severity: wrong-output. Input: realistic script (an `INSERT` script whose
/// `SECTIONS` block supplies a default with `PROVIDE(heap_base = small_heap);`,
/// an object that defines `heap_base` itself, and the build overriding it with
/// `-Wl,--defsym=heap_base=big_heap` after the objects; round-25 native PROVIDE
/// fuzzer seed 250099 (aarch64, `--defsym=p0=p1`), reduced; aarch64 GNU ld 2.44
/// behaves the same).
///
/// GNU ld's PROVIDE defines its name only when it is referenced and not
/// defined by a regular object; `heap_base` is defined by `pool.o`, so the
/// PROVIDE never fires and the `--defsym` replaces the object's definition:
/// GNU ld 2.44 prints `big` (and for a numeric `--defsym=heap_base=0x1000`
/// writes `heap_base` = 0x1000). bald activates the `INSERT` script's PROVIDE
/// once the `--defsym` displaces the object's definition and lets it win:
/// the program prints `small` (and a numeric `--defsym` is ignored). With the
/// PROVIDE outside the `SECTIONS` block, in an implicit script, in a complete
/// `-T` script, or with the `--defsym` before the objects, bald agrees. The
/// same activation also makes bald evaluate the PROVIDE in an implicit
/// script: when its right-hand side names an undefined symbol
/// (`PROVIDE(heap_base = board_heap);`), bald refuses the link "undefined
/// symbol `board_heap` in a script expression" while GNU ld 2.44 links and
/// prints `big`.
/// Likely: crates/bald-elf-provide-facts (positional PROVIDE activation
/// treats a regular definition replaced by a later `--defsym` as undefined).
#[test]
fn gnu_defsym_over_an_object_definition_keeps_the_script_provide_inactive() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern char heap_base[], big_heap[], small_heap[];\n\
         int main(void) { puts(heap_base == big_heap ? \"big\" : heap_base == small_heap ? \"small\" : \"own\"); return 0; }\n",
    );
    case.write("pool.c", "char heap_base[16];\nchar big_heap[16], small_heap[16];\n");
    case.gcc(&["-O1", "-c", "main.c", "pool.c"]);
    case.write(
        "heap.ld",
        "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n  PROVIDE(heap_base = small_heap);\n}\nINSERT AFTER .text;\n",
    );
    case.write("board.ld", "PROVIDE(heap_base = board_heap);\n");
    let forms: [&[&str]; 2] = [
        &["main.o", "pool.o", "-Wl,-T,heap.ld", "-Wl,--defsym=heap_base=big_heap"],
        &["main.o", "pool.o", "board.ld", "-Wl,--defsym=heap_base=big_heap"],
    ];
    for args in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok("big\n"), "GNU ld 2.44: {args:?}");
    }
    for args in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok("big\n"),
            "{args:?}: pool.o defines heap_base, so the PROVIDE stays inactive and the --defsym wins"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (a program that pins a
/// reference to an old symbol version with `__asm__(".symver
/// read_cfg,read_cfg@LIBCFG_1.0")`, as binaries built to run against older
/// library releases do, linked with an implicit script that supplies a
/// fallback `PROVIDE(read_cfg = builtin_cfg);`; round-25 native fuzzer seed
/// 1186 (`PROVIDE_HIDDEN` in an `INSERT` script), reduced; the same happens
/// with glibc's `memcpy@GLIBC_2.2.5` and `PROVIDE(memcpy = fast_copy);`, and
/// with aarch64 GNU ld 2.44).
///
/// A versioned reference `read_cfg@LIBCFG_1.0` is a reference to that
/// version node, not to the unversioned `read_cfg`: GNU ld's PROVIDE sees no
/// reference to its name and stays inactive, and the pinned reference binds
/// to the shared library's `read_cfg@LIBCFG_1.0`. GNU ld 2.44 prints
/// `old` and imports `read_cfg@LIBCFG_1.0` (also with the PROVIDE in an
/// `INSERT` script). bald activates the PROVIDE for the pinned reference and
/// binds it to `builtin_cfg`: the program prints `builtin` and never calls
/// the library.
/// Likely: crates/bald-resolve-script-opening / crates/bald-script-early
/// (PROVIDE activation matches a `name@version` reference by its bare name).
#[test]
fn gnu_provide_is_not_activated_by_a_version_pinned_reference() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "cfg.c",
        "const char *read_cfg_old(void) { return \"old\"; }\n__asm__(\".symver read_cfg_old,read_cfg@LIBCFG_1.0\");\n\
         const char *read_cfg(void) { return \"new\"; }\n",
    );
    case.write("cfg.map", "LIBCFG_1.0 { };\nLIBCFG_2.0 { global: read_cfg; } LIBCFG_1.0;\n");
    case.gcc(&[
        "-O1",
        "-fPIC",
        "-shared",
        "cfg.c",
        "-o",
        "libcfg.so",
        "-Wl,-soname,libcfg.so",
        "-Wl,--version-script=cfg.map",
    ]);
    case.write(
        "main.c",
        "#include <stdio.h>\nextern const char *read_cfg(void);\n__asm__(\".symver read_cfg,read_cfg@LIBCFG_1.0\");\n\
         const char *builtin_cfg(void) { return \"builtin\"; }\nint main(void) { puts(read_cfg()); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c"]);
    case.write("fallback.ld", "PROVIDE(read_cfg = builtin_cfg);\n");
    let args = ["main.o", "fallback.ld", "-L.", "-lcfg", "-Wl,-rpath,$ORIGIN"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("old\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("old\n"),
        "read_cfg@LIBCFG_1.0 does not activate PROVIDE(read_cfg) and binds to libcfg.so"
    );
}

/// Severity: runtime. Input: compiler-generated (`LDFLAGS` that force a
/// symbol in and supply its default from a script ahead of the objects,
/// `gcc -Wl,-u,pool_size defaults.ld main.o libpool.a` with `defaults.ld` =
/// `PROVIDE(pool_size = default_pool_size);`, where a member of `libpool.a`
/// also defines `pool_size`; round-25 native fuzzer seed 1318 (i386,
/// `PROVIDE_HIDDEN`), reduced; `--require-defined`, an earlier `EXTERN()`
/// script, an `INSERT` script given with `-T`, and aarch64 GNU ld 2.44
/// behave the same).
///
/// GNU ld enters `-u`/`--require-defined`/`EXTERN` names as undefined
/// references before it opens any input, so when the implicit script is
/// read `pool_size` is already referenced and undefined: the PROVIDE
/// defines it there, and `libpool.a(pool.o)` is never extracted for it. GNU
/// ld 2.44 prints `421` (the script default). bald counts only object
/// references read before the script and treats the PROVIDE as inactive at
/// its position, so the archive member is extracted and wins: the program
/// prints `146`. With the script after `main.o`, bald agrees. (The
/// opposite symptom, a rooted PROVIDE taken too early, is
/// `audit25_provide::gnu_rooted_provide_with_a_later_operand_keeps_an_as_needed_definer`.)
/// Likely: crates/bald-resolve-script-opening (positional PROVIDE
/// activation ignores command-line roots, which precede every input).
#[test]
fn gnu_command_line_undefined_activates_an_earlier_script_provide() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern int pool_size;\nint default_pool_size = 421;\n\
         int main(void) { printf(\"%d\\n\", pool_size); return 0; }\n",
    );
    case.write("pool.c", "int pool_size = 146;\n");
    case.gcc(&["-O1", "-c", "main.c", "pool.c"]);
    ok(Command::new("ar").args(["rcs", "libpool.a", "pool.o"]).current_dir(&case.dir), "ar");
    case.write("defaults.ld", "PROVIDE(pool_size = default_pool_size);\n");
    let forms: [&[&str]; 2] = [
        &["-Wl,-u,pool_size", "defaults.ld", "main.o", "libpool.a"],
        &["-Wl,--require-defined=pool_size", "defaults.ld", "main.o", "libpool.a"],
    ];
    for args in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok("421\n"), "GNU ld 2.44: {args:?}");
    }
    for args in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok("421\n"),
            "{args:?}: the command-line root makes the PROVIDE active at its position"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (a host program whose
/// plugin-interface library `libhost.so` calls back into `on_event`, a
/// default supplied by a script in `LDFLAGS` ahead of the objects,
/// `gcc defaults.ld main.o libextra.a libhost.so` with `defaults.ld` =
/// `PROVIDE(on_event = default_on_event);`, and an unrelated archive whose
/// member weakly defines `on_event`; round-25 native fuzzer seed 1257
/// (aarch64, with `--wrap`), reduced; with no script GNU ld refuses the link
/// "libhost.so: undefined reference to `on_event`", which bald documents as
/// a leniency).
///
/// GNU ld folds the PROVIDE after all inputs are loaded, when `libhost.so`'s
/// reference makes `on_event` referenced and undefined, so the script
/// defines it; archives are not revisited for a shared library's reference
/// read after them. GNU ld 2.44 prints `default` and no `ctor extra`.
/// bald's backward extraction for the shared library's reference (the
/// leniency for a name that would otherwise stay undefined) extracts
/// `libextra.a(extra.o)` although the script defines the name: its
/// constructor runs and its weak `on_event` replaces the default
/// (`ctor extra`, `extra`). With the script after `libhost.so` bald agrees.
/// The same happens for an object's reference read after the archive
/// (`gcc defaults.ld libextra.a direct.o`, also with a complete `-T`
/// script listed first): GNU ld 2.44 prints `default`, bald's backward
/// extraction (the lld-style leniency for misordered archives) prints
/// `extra`.
/// Related to `audit25_provide::gnu_provide_that_drops_an_as_needed_library_drops_its_backward_demand`
/// (there the library itself is dropped); here the library stays needed.
/// Likely: crates/bald-resolve-extract-expressions /
/// crates/bald-resolve-extract-demand (backward DSO-reference extraction
/// does not consult a script PROVIDE that the reference activates).
#[test]
fn gnu_provide_satisfying_a_later_reference_blocks_backward_extraction() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern void host_run(void);\nvoid default_on_event(void) { puts(\"default\"); }\n\
         int main(void) { host_run(); return 0; }\n",
    );
    case.write(
        "extra.c",
        "#include <stdio.h>\n__attribute__((weak)) void on_event(void) { puts(\"extra\"); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor extra\"); }\n",
    );
    case.write("host.c", "extern void on_event(void);\nvoid host_run(void) { on_event(); }\n");
    case.write(
        "direct.c",
        "#include <stdio.h>\nextern void on_event(void);\nvoid default_on_event(void) { puts(\"default\"); }\n\
         int main(void) { on_event(); return 0; }\n",
    );
    case.gcc(&["-O1", "-c", "main.c", "extra.c", "direct.c"]);
    case.gcc(&["-O1", "-fPIC", "-shared", "host.c", "-o", "libhost.so", "-Wl,-soname,libhost.so"]);
    ok(Command::new("ar").args(["rcs", "libextra.a", "extra.o"]).current_dir(&case.dir), "ar");
    case.write("defaults.ld", "PROVIDE(on_event = default_on_event);\n");
    let forms: [&[&str]; 2] = [
        &["defaults.ld", "main.o", "libextra.a", "libhost.so", "-Wl,-rpath,$ORIGIN"],
        &["defaults.ld", "libextra.a", "direct.o"],
    ];
    for args in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok("default\n"), "GNU ld 2.44: {args:?}");
    }
    for args in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok("default\n"),
            "{args:?}: the PROVIDE satisfies the later reference; libextra.a(extra.o) stays out"
        );
    }
}

/// Severity: crash. Input: compiler-generated (an executable with a version
/// script `{ global: open_db; main; local: *; };` that defines its own
/// `open_db`, linked with a support object that pins
/// `__asm__(".symver open_db,open_db@LIBDB_2")` to the shared library's
/// version, as compatibility shims do; round-25 native fuzzer seed 1913
/// (aarch64, the pinned reference from an archive member), reduced; x86-64
/// behaves the same).
///
/// A reference to `open_db@LIBDB_2` binds to a definition of that version:
/// the executable's own `open_db` is unversioned (base), so GNU ld 2.44
/// binds the pinned reference to `libdb.so`'s `open_db@@LIBDB_2` (imported
/// as `open_db@LIBDB_2`) and prints `main` then `lib`. bald binds the
/// pinned reference to the executable's `open_db`, and with the version
/// script its debug build then panics in
/// `bald-layout-assign-records/src/lib.rs:210` (`left: Some(Node(0)),
/// right: Some(Base)`): the version class of the defining object symbol
/// disagrees with the class of the versioned global it now defines (the
/// assertion `audit25_exports::defsym_alias_is_classified_by_its_own_name_when_localizing_symtab`
/// also reaches; here the cause is the binding itself). (Without
/// a version script GNU ld refuses the link, and bald links it binding both
/// calls to the executable.)
/// Likely: crates/bald-resolve-symver (a `name@VERSION` reference is
/// satisfied by an unversioned regular definition of `name`) and
/// crates/bald-layout-assign-records/src/lib.rs (`localize_script_records`).
#[test]
fn gnu_pinned_reference_beside_an_own_definition_binds_the_library_version() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write("db.c", "const char *open_db(void) { return \"lib\"; }\n");
    case.write("db.map", "LIBDB_2 { global: *; };\n");
    case.gcc(&[
        "-O1",
        "-fPIC",
        "-shared",
        "db.c",
        "-o",
        "libdb.so",
        "-Wl,-soname,libdb.so",
        "-Wl,--version-script=db.map",
    ]);
    case.write(
        "main.c",
        "#include <stdio.h>\nconst char *open_db(void) { return \"main\"; }\nconst char *compat_open(void);\n\
         int main(void) { puts(open_db()); puts(compat_open()); return 0; }\n",
    );
    case.write(
        "compat.c",
        "extern const char *open_db(void);\n__asm__(\".symver open_db,open_db@LIBDB_2\");\n\
         const char *compat_open(void) { return open_db(); }\n",
    );
    case.gcc(&["-O1", "-c", "main.c", "compat.c"]);
    case.write("app.map", "{ global: open_db; main; local: *; };\n");
    let args = ["main.o", "compat.o", "-Wl,--version-script=app.map", "-L.", "-ldb", "-Wl,-rpath,$ORIGIN"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("main\nlib\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("main\nlib\n"),
        "open_db@LIBDB_2 binds to libdb.so, not to the executable's unversioned open_db"
    );
}
