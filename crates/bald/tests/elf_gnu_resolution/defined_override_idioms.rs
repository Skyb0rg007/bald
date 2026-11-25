#![cfg(target_os = "linux")]
//! Round-25 audit of the GNU script-binding repair (5cfda7ca2): positional
//! script assignments and `DEFINED()` override-or-default idioms in
//! implicit, `INSERT` and complete `-T` scripts, compared with GNU ld 2.44
//! (x86-64, aarch64 and riscv64 behave the same).

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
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

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// A scratch directory with `bald/ld` and `ref/ld` (GNU ld 2.44) for
/// `gcc -B<dir>/`, holding the hook program: `main.o` calls `hook(5)` and
/// prints the result, `dflt.o` defines `default_hook` (returns `x + 1`),
/// `user.o` (also archived as `libuser.a`) defines the override `hook`
/// (returns `7000 + x`) and has a constructor printing `ctor user`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Option<Self> {
        if !have(&["gcc", "ar"]) {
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
            std::os::unix::fs::symlink(target, dir.join(sub).join("ld")).unwrap();
        }
        let case = Self { _tmp: tmp, dir };
        for (name, text) in [
            (
                "main",
                "#include <stdio.h>\nextern int hook(int);\nint main(void) { printf(\"%d\\n\", hook(5)); return 0; }\n",
            ),
            ("dflt", "int default_hook(int x) { return x + 1; }\n"),
            (
                "user",
                "#include <stdio.h>\nint hook(int x) { return 7000 + x; }\n\
                 __attribute__((constructor)) static void c(void) { puts(\"ctor user\"); }\n",
            ),
        ] {
            std::fs::write(case.dir.join(format!("{name}.c")), text).unwrap();
            ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
        }
        ok(Command::new("ar").args(["rcs", "libuser.a", "user.o"]).current_dir(&case.dir), "ar");
        Some(case)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    /// `gcc -B<linker>/ <args>`, then run the program.
    fn run(&self, linker: &str, args: &[&str]) -> Result<String, String> {
        let exe = format!("{linker}.out");
        let out = Command::new("gcc")
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(["-o", &exe])
            .args(args)
            .env("BALD_CACHE", "0")
            .current_dir(&self.dir)
            .output()
            .unwrap();
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).into_owned());
        }
        let run = Command::new(self.dir.join(&exe))
            .env("LD_LIBRARY_PATH", &self.dir)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        if !run.status.success() {
            return Err(format!("{exe} exited with {}", run.status));
        }
        Ok(String::from_utf8_lossy(&run.stdout).into_owned())
    }
}

/// Severity: runtime. Input: real-script idiom (the override-or-default
/// assignment `hook = DEFINED(hook) ? hook : default_hook;` that embedded
/// and hosted scripts use for handlers, in an implicit script: `gcc main.o
/// hooks.ld dflt.o libuser.a`; round-25 PROVIDE fuzzer seed 70095
/// (riscv64, segfault) reduces to it and seed 70176 (aarch64, bald refuses
/// "undefined symbol `t2` in a script expression") has the same shape; the
/// same holds for an `INSERT` or a complete `-T` script, `-static`, a
/// `gcc -flto` override member, and aarch64/riscv64 GNU ld 2.44).
///
/// GNU ld folds a plain script assignment at its command-line position
/// (`open_input_bfds`), but `exp_fold_tree` only defines the name there
/// when the expression is valid, or fakes a zero for a name that is still
/// `bfd_link_hash_new`. `hook` is already referenced (undefined) and
/// `default_hook` is not yet defined, so nothing is defined: the later
/// `libuser.a(user.o)` is extracted for `hook` (its constructor runs), and
/// in the final pass `DEFINED(hook)` is true, so `hook` keeps the user
/// override. GNU ld 2.44 prints `ctor user` and `7005`; even the plain
/// alias `hook = default_hook;` extracts the member (`ctor user`, `6`).
/// bald treats every plain assignment as defining its name at its position
/// regardless of operand availability, never extracts `user.o` and calls
/// the default (`6`): the user's handler and constructor are silently
/// dropped.
/// Likely: crates/bald-resolve-script-opening/src/lib.rs (`process`: a
/// `!provider.provide` assignment is activated unconditionally; operand
/// readiness is only computed for PROVIDEs).
#[test]
fn gnu_assignment_with_a_later_operand_does_not_preempt_an_archive_override() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write("hooks.ld", "hook = DEFINED(hook) ? hook : default_hook;\n");
    case.write("alias.ld", "hook = default_hook;\n");
    let args = ["main.o", "hooks.ld", "dflt.o", "libuser.a"];
    let alias = ["main.o", "alias.ld", "dflt.o", "libuser.a"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("ctor user\n7005\n"), "GNU ld 2.44");
    assert_eq!(case.run("ref", &alias).as_deref(), Ok("ctor user\n6\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("ctor user\n7005\n"),
        "default_hook is undefined at the script, so hook stays undefined there and libuser.a supplies it"
    );
    assert_eq!(case.run("bald", &alias).as_deref(), Ok("ctor user\n6\n"), "the member is still extracted");
}

/// Severity: runtime. Input: real-script idiom (the override-or-default
/// PROVIDE `PROVIDE(hook = DEFINED(hook) ? hook : default_hook);` in an
/// implicit script followed by the object that overrides it: `gcc main.o
/// dflt.o hooks.ld user.o`; found probing the round-23 test
/// `gnu_self_defined_provide_before_a_defining_library_takes_its_default`
/// with a later object instead of a DSO; `main.o hooks.ld dflt.o user.o`, an
/// archive member instead of `user.o`, and aarch64/riscv64 GNU ld 2.44
/// behave the same).
///
/// GNU ld folds the PROVIDE at its position, where `hook` is referenced and
/// undefined, and in the final pass evaluates `DEFINED(hook)` against the
/// symbol table: the later regular object `user.o` defines `hook`, so the
/// value is `hook` itself and the user's override wins. GNU ld 2.44 prints
/// `ctor user` and `7005`. (Only a later shared library's definition does
/// not count, which is the round-23 test
/// `gnu_self_defined_provide_before_a_defining_library_takes_its_default`.)
/// bald links `user.o` (its constructor runs) but evaluates `DEFINED(hook)`
/// as false and binds `hook` to `default_hook` (`6`): the override is
/// silently ignored. A plain assignment of the same form keeps `7005`.
/// Likely: crates/bald-layout-script-state/src/lib.rs (`LayoutEnv::defined`:
/// the 5cfda7ca2 guard returns false for a positionally provided
/// `DEFINED(self)` whenever no definition preceded the PROVIDE, also when
/// a later object really defines the name).
#[test]
fn gnu_self_defined_provide_sees_a_later_object_override() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write("hooks.ld", "PROVIDE(hook = DEFINED(hook) ? hook : default_hook);\n");
    let args = ["main.o", "dflt.o", "hooks.ld", "user.o"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("ctor user\n7005\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("ctor user\n7005\n"),
        "user.o defines hook, so DEFINED(hook) is true and the override wins"
    );
}

/// Severity: wrong-output. Input: real-script idiom (the override-or-default
/// assignment `hook = DEFINED(hook) ? hook : fallback;` and the selector
/// `PROVIDE(hook = DEFINED(impl) ? impl : fallback);` in an implicit script,
/// with the fallback in a later archive: `gcc main.o user.o hooks.ld
/// libfb.a`; round-25 PROVIDE fuzzer seed 60010 (x86-64, `INSERT` script
/// with `PROVIDE_HIDDEN` selectors) reduces to it; `INSERT` scripts,
/// `PROVIDE_HIDDEN`, `-static` and aarch64 GNU ld 2.44 behave the same).
///
/// GNU ld folds the statement at its command-line position and evaluates
/// only the branch the condition selects: `hook` (respectively `impl`) is
/// already defined there, so `fallback` is never looked up, creates no
/// undefined reference, and `libfb.a(fb.o)` is not extracted. GNU ld 2.44
/// prints only `ctor user` and `7005` / `105`. (With the script before the definition
/// both linkers extract `fb.o`.) bald collects `fallback` as a script read
/// whatever the `DEFINED()` test yields at that position and extracts
/// `fb.o`: its constructor runs (`ctor fallback`) and its code and data
/// are linked into a program that never uses them.
/// Likely: crates/bald-script-expr/src/lib.rs (`guarded_refs` keeps the
/// unguarded branch's names as unconditional reads) and
/// crates/bald-resolve-script-opening/src/lib.rs (expression reads seed
/// archive demand without evaluating the `DEFINED()` guard at their
/// position).
#[test]
fn gnu_defined_guard_true_at_the_script_does_not_extract_the_fallback() {
    let Some(case) = Case::new() else {
        return;
    };
    for (name, text) in [
        ("impl", "int impl(int x) { return 100 + x; }\n"),
        (
            "fb",
            "#include <stdio.h>\nint fallback(int x) { return x + 2; }\n\
             __attribute__((constructor)) static void c(void) { puts(\"ctor fallback\"); }\n",
        ),
    ] {
        case.write(&format!("{name}.c"), text);
        ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
    }
    ok(Command::new("ar").args(["rcs", "libfb.a", "fb.o"]).current_dir(&case.dir), "ar");
    case.write("self.ld", "hook = DEFINED(hook) ? hook : fallback;\n");
    case.write("select.ld", "PROVIDE(hook = DEFINED(impl) ? impl : fallback);\n");
    let forms: [(&[&str], &str); 2] = [
        (&["main.o", "user.o", "self.ld", "libfb.a"], "ctor user\n7005\n"),
        (&["main.o", "impl.o", "select.ld", "libfb.a"], "105\n"),
    ];
    for (args, expected) in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok(expected), "GNU ld 2.44: {args:?}");
    }
    for (args, expected) in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok(expected),
            "{args:?}: the DEFINED() test is true at the script, so fallback is not read and fb.o stays out"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (a program whose board
/// library references `platform_hook`, an implicit script
/// `PROVIDE(platform_hook = board_init);`, and a later `--as-needed`
/// platform library that also defines `platform_hook` and itself references
/// `core_hook` from an archive listed earlier: `gcc main.o libcore.a
/// libboard.a defaults.ld -Wl,--as-needed libplat.so`; round-25 PROVIDE
/// fuzzer seed 60134 (riscv64), reduced; `--defsym=platform_hook=board_init`
/// instead of the script, and aarch64 GNU ld 2.44, behave the same).
///
/// At the script position `platform_hook` is referenced and undefined, so
/// GNU ld's PROVIDE defines it; `libplat.so` then satisfies nothing, is
/// dropped by `--as-needed` together with its references, and nothing asks
/// for `core_hook`. GNU ld 2.44 prints only `main`, with no `libplat.so`
/// in DT_NEEDED. bald also drops `libplat.so`, but first lets its
/// `core_hook` reference extract `libcore.a(core.o)` backwards (the
/// documented leniency for a name GNU ld would report undefined, which it
/// does not here): `core.o`'s constructor runs (`ctor core`) in a program
/// that does not use it. With an object defining `platform_hook` instead
/// of the PROVIDE, bald matches GNU ld.
/// Likely: crates/bald-resolve-extract-expressions/src/lib.rs /
/// crates/bald-elf-prepare/src/lib.rs (backward extraction from shared
/// library references decides the `--as-needed` library is live before the
/// script or `--defsym` definition that makes it unneeded is counted).
#[test]
fn gnu_provide_that_drops_an_as_needed_library_drops_its_backward_demand() {
    if !have(&["readelf"]) {
        return;
    }
    let Some(case) = Case::new() else {
        return;
    };
    for (name, text) in [
        (
            "app",
            "#include <stdio.h>\nextern void board_init(void);\nint main(void) { board_init(); puts(\"main\"); return 0; }\n",
        ),
        (
            "core",
            "#include <stdio.h>\nvoid core_hook(void) { puts(\"core_hook\"); }\n\
             __attribute__((constructor)) static void c(void) { puts(\"ctor core\"); }\n",
        ),
        (
            "board",
            "extern void platform_hook(void);\nvoid board_init(void) {}\nvoid board_late(void) { platform_hook(); }\n",
        ),
    ] {
        case.write(&format!("{name}.c"), text);
        ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
    }
    case.write("plat.c", "extern void core_hook(void);\nvoid platform_hook(void) { core_hook(); }\n");
    ok(
        Command::new("gcc")
            .args(["-O1", "-fPIC", "-shared", "plat.c", "-o", "libplat.so", "-Wl,-soname,libplat.so"])
            .current_dir(&case.dir),
        "libplat.so",
    );
    ok(Command::new("ar").args(["rcs", "libcore.a", "core.o"]).current_dir(&case.dir), "ar");
    ok(Command::new("ar").args(["rcs", "libboard.a", "board.o"]).current_dir(&case.dir), "ar");
    case.write("defaults.ld", "PROVIDE(platform_hook = board_init);\n");
    let args =
        ["app.o", "libcore.a", "libboard.a", "defaults.ld", "-Wl,--as-needed", "libplat.so", "-Wl,--no-as-needed"];
    let link = |linker: &str| {
        case.run(linker, &args).map(|run| {
            let dynamic = ok(Command::new("readelf").arg("-dW").arg(case.dir.join(format!("{linker}.out"))), "readelf");
            format!("{run}libplat.so needed: {}", String::from_utf8_lossy(&dynamic.stdout).contains("[libplat.so]"))
        })
    };
    let reference = link("ref");
    assert_eq!(reference.as_deref(), Ok("main\nlibplat.so needed: false"), "GNU ld 2.44");
    assert_eq!(link("bald"), reference, "the dropped libplat.so's core_hook reference extracts nothing");
}

/// Severity: runtime. Input: compiler-generated (a program with a weak
/// `board_hook` reference, an implicit script `PROVIDE(board_hook =
/// default_hook);` listed inside the group of mutually dependent libraries,
/// and a board library whose `default_hook` member needs `board_setup` from
/// a member that also defines `board_hook`: `gcc main.o -Wl,--start-group
/// libboard.a hooks.ld -Wl,--end-group`; round-25 PROVIDE fuzzer seed 60094
/// (aarch64, nested `DEFINED()` selector), reduced; `-static` and aarch64
/// GNU ld 2.44 behave the same).
///
/// GNU ld folds the PROVIDE at its position in the group's first pass:
/// `board_hook` is referenced and undefined, so the PROVIDE is taken
/// (`etree_provided`), and its read of `default_hook` makes the group
/// rescan extract `dflt.o`, then `board.o` for `board_setup`. `board.o`'s
/// `board_hook` arrives after the PROVIDE was taken and does not replace
/// it: GNU ld 2.44 prints `default_hook`. bald lets the member extracted
/// by the rescan define `board_hook` and prints `board_hook`. Outside a
/// group (`main.o hooks.ld libboard.a`) or with the script first in the
/// group, bald matches GNU ld.
/// Likely: crates/bald-resolve-script-opening/src/lib.rs (group providers:
/// `pending`/`settle_pending` re-check `defined` against members extracted
/// on the rescan the PROVIDE's own read caused, instead of keeping the
/// first-pass acceptance).
#[test]
fn gnu_provide_taken_in_a_group_pass_keeps_its_value_over_a_rescan_member() {
    let Some(case) = Case::new() else {
        return;
    };
    for (name, text) in [
        (
            "weakmain",
            "#include <stdio.h>\nextern const char *board_hook(void) __attribute__((weak));\n\
             int main(void) { puts(board_hook ? board_hook() : \"none\"); return 0; }\n",
        ),
        (
            "dhook",
            "extern void board_setup(void);\n\
             const char *default_hook(void) { board_setup(); return \"default_hook\"; }\n",
        ),
        ("board", "void board_setup(void) {}\nconst char *board_hook(void) { return \"board_hook\"; }\n"),
    ] {
        case.write(&format!("{name}.c"), text);
        ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
    }
    ok(Command::new("ar").args(["rcs", "libboard.a", "dhook.o", "board.o"]).current_dir(&case.dir), "ar");
    case.write("grouphooks.ld", "PROVIDE(board_hook = default_hook);\n");
    let args = ["weakmain.o", "-Wl,--start-group", "libboard.a", "grouphooks.ld", "-Wl,--end-group"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("default_hook\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("default_hook\n"),
        "the PROVIDE was taken in the first group pass; board.o arrives later"
    );
}

/// GNU ld 2.44's own default PIE script (`ld --verbose -pie`) with
/// `statement` added at the top of its `SECTIONS` block.
fn full_script(statement: &str) -> String {
    let out = ok(Command::new(gnu_ld()).args(["--verbose", "-pie"]), "ld --verbose");
    let text = String::from_utf8_lossy(&out.stdout);
    let body: Vec<&str> = text.split("==================================================").collect();
    assert!(body.len() >= 3, "ld --verbose prints its default script");
    let script: String =
        body[1].lines().filter(|line| !line.contains("SEARCH_DIR")).map(|line| format!("{line}\n")).collect();
    script.replacen("SECTIONS\n{\n", &format!("SECTIONS\n{{\n  {statement}\n"), 1)
}

/// Severity: runtime. Input: compiler-generated (a program with a weak
/// `board_hook` reference, a board library whose member defines a weak
/// `board_hook` and `board_init`, an `INSERT` fragment `-T extra.ld` given
/// before the libraries and the project's complete `-T full.ld` (GNU ld's
/// default PIE script plus `PROVIDE(board_hook = board_init);`) after them:
/// `gcc main.o -Wl,-T,extra.ld libboard.a -Wl,-T,full.ld`; round-25
/// PROVIDE fuzzer seed 60112 (riscv64), reduced; a strong archive
/// definition and aarch64/riscv64 GNU ld 2.44 behave the same).
///
/// GNU ld parses each `-T` script at its own command-line position: the
/// full script's PROVIDE comes after `libboard.a`, whose `board.o` (pulled
/// for `board_init`) already defines `board_hook`, so the PROVIDE is not
/// taken and the program calls the library's `board_hook` (GNU ld 2.44
/// prints `board_hook`). bald folds the full script's PROVIDE as if it
/// stood at the earlier `INSERT` script's position, where `board_hook` was
/// still undefined, and binds it to `board_init` (prints `board_init`).
/// Without the earlier `INSERT` fragment, with an implicit assignment
/// script in its place, or with the PROVIDE in a second `INSERT` script
/// instead of a full one, bald matches GNU ld.
/// Likely: crates/bald-args-defsym-order/src/implicit.rs /
/// crates/bald-elf-provide-facts/src/positional.rs (the command positions
/// recorded for a full `-T` script that follows an `INSERT` script: since
/// 5cfda7ca2 `explicit` also positions non-`INSERT` scripts' PROVIDEs, and
/// the merged program gives the full script's commands the first script's
/// position).
#[test]
fn gnu_full_script_after_an_insert_script_folds_its_provide_at_its_own_position() {
    let Some(case) = Case::new() else {
        return;
    };
    for (name, text) in [
        (
            "hookmain",
            "#include <stdio.h>\nextern const char *board_init(void);\n\
             extern const char *board_hook(void) __attribute__((weak));\n\
             int main(void) { board_init(); puts(board_hook ? board_hook() : \"none\"); return 0; }\n",
        ),
        (
            "boardw",
            "__attribute__((weak)) const char *board_hook(void) { return \"board_hook\"; }\n\
             const char *board_init(void) { return \"board_init\"; }\n",
        ),
    ] {
        case.write(&format!("{name}.c"), text);
        ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
    }
    ok(Command::new("ar").args(["rcs", "libboard.a", "boardw.o"]).current_dir(&case.dir), "ar");
    case.write("extra.ld", "SECTIONS { .text.extra : { *(.text.extra) } } INSERT AFTER .text;\n");
    case.write("full.ld", &full_script("PROVIDE(board_hook = board_init);"));
    let args = ["hookmain.o", "-Wl,-T,extra.ld", "libboard.a", "-Wl,-T,full.ld"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("board_hook\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("board_hook\n"),
        "the full script's PROVIDE follows libboard.a, which already defines board_hook"
    );
}

/// Whether `gcc -flto` objects can be archived and linked.
fn have_gcc_lto(case: &Case) -> bool {
    case.write("probe.c", "int probe(void) { return 0; }\n");
    let built = Command::new("gcc").args(["-O1", "-flto", "-c", "probe.c"]).current_dir(&case.dir).output();
    let archived = Command::new("gcc-ar").args(["rcs", "libprobe.a", "probe.o"]).current_dir(&case.dir).output();
    let usable = built.is_ok_and(|out| out.status.success()) && archived.is_ok_and(|out| out.status.success());
    if !usable {
        eprintln!("skipping: gcc -flto/gcc-ar missing");
    }
    usable
}

/// Severity: runtime. Input: compiler-generated (a program calling `hook`
/// and `util_name`, a native `libhook.a` that implements `hook`, an
/// implicit script `PROVIDE(hook = default_hook);`, and a later `gcc -flto`
/// `libutil.a` holding `default_hook` and `util_name`: `gcc -flto app.o
/// libhook.a defaults.ld libutil.a`; round-25 PROVIDE fuzzer seed 60198
/// (clang ThinLTO members, `PROVIDE(p0 = DEFINED(p0) ? p0 : t2)` refused
/// "undefined symbol `t2` in a script expression"), reduced; clang `-flto`
/// with LLVMgold, `-static` and aarch64 GNU ld 2.44 behave the same).
///
/// At the script position `libhook.a(hookimpl.o)` has already been
/// extracted for `hook`, so GNU ld's PROVIDE sees a defined name and is
/// not taken: GNU ld 2.44 prints `libhook util`. bald takes the PROVIDE
/// and binds `hook` to `default_hook` (`default_hook util`): the library's
/// implementation is silently replaced. The self-default form
/// `PROVIDE(hook = DEFINED(hook) ? hook : 0);` gives `hook` the value 0
/// (crash), and an RHS naming an undefined symbol is refused. Only an
/// extracted IR member after the script triggers it: with a native
/// `libutil.a`, an IR member before the script, or `hook` in a plain
/// object, bald matches GNU ld.
/// Likely: crates/bald-elf-prepare/src/lib.rs /
/// crates/bald-lto-symbols/src/references.rs (5cfda7ca2's IR archive
/// chronology: with original IR present, positional PROVIDE facts are
/// computed against the post-LTO inputs and ignore the native archive
/// member extracted before the script).
#[test]
fn gnu_provide_after_an_archive_definition_stays_inactive_with_a_later_ir_member() {
    let Some(case) = Case::new() else {
        return;
    };
    if !have_gcc_lto(&case) {
        return;
    }
    case.write(
        "app.c",
        "#include <stdio.h>\nextern const char *hook(void);\nextern const char *util_name(void);\n\
         int main(void) { printf(\"%s %s\\n\", hook(), util_name()); return 0; }\n",
    );
    case.write("hookimpl.c", "const char *hook(void) { return \"libhook\"; }\n");
    case.write(
        "util.c",
        "const char *default_hook(void) { return \"default_hook\"; }\n\
         const char *util_name(void) { return \"util\"; }\n",
    );
    ok(Command::new("gcc").args(["-O1", "-c", "app.c", "hookimpl.c"]).current_dir(&case.dir), "gcc");
    ok(Command::new("gcc").args(["-O1", "-flto", "-c", "util.c"]).current_dir(&case.dir), "gcc -flto");
    ok(Command::new("ar").args(["rcs", "libhook.a", "hookimpl.o"]).current_dir(&case.dir), "ar");
    ok(Command::new("gcc-ar").args(["rcs", "libutil.a", "util.o"]).current_dir(&case.dir), "gcc-ar");
    case.write("ltodefaults.ld", "PROVIDE(hook = default_hook);\n");
    let args = ["-flto", "app.o", "libhook.a", "ltodefaults.ld", "libutil.a"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("libhook util\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("libhook util\n"),
        "libhook.a defines hook before the script, so the PROVIDE is not taken"
    );
}

/// Severity: runtime. Input: compiler-generated (a program with a weak
/// `hook` reference, an implicit script `PROVIDE(hook = fallback);` at the
/// start of a library group, an archive whose `user.o` needs `hook` and
/// whose `impl.o` defines it (with a constructor), an object in the group
/// that needs `user.o`, and `fallback` in an object later in the group:
/// `gcc main.o -Wl,--start-group hooks.ld libhook.a x.o fallback.o
/// -Wl,--end-group`; round-25 PROVIDE fuzzer seed 60168 (riscv64, an
/// `--as-needed` library in the group; seen as an extra `.dynsym` export),
/// reduced; a `libfallback.a` instead of `fallback.o` behaves the same).
///
/// GNU ld re-walks every statement of a group on each pass, the script's
/// PROVIDE included: in the first pass `hook` is referenced but `fallback`
/// is not yet defined, so nothing is defined; in the second pass
/// `fallback` is defined and the PROVIDE defines `hook` before
/// `libhook.a` is rescanned, so `user.o` (pulled for `x.o`'s reference)
/// finds `hook` defined and `impl.o` stays out. GNU ld 2.44 prints only
/// `fallback`. bald extracts `impl.o` in the rescan (`ctor impl`), though
/// the PROVIDE still supplies the value. With `x.o` before the group (so
/// `user.o` is pulled in the first pass) both linkers extract `impl.o`.
/// Likely: crates/bald-resolve-script-opening/src/lib.rs
/// (`settle_pending` activates a group PROVIDE only from the group's end,
/// so rescans of members before it in the same group are not suppressed).
#[test]
fn gnu_group_provide_defined_on_a_later_pass_keeps_the_rescanned_member_out() {
    let Some(case) = Case::new() else {
        return;
    };
    for (name, text) in [
        (
            "weakhook",
            "#include <stdio.h>\nextern const char *hook(void) __attribute__((weak));\n\
             int main(void) { puts(hook ? hook() : \"none\"); return 0; }\n",
        ),
        ("huser", "extern const char *hook(void);\nconst char *use_hook(void) { return hook(); }\n"),
        (
            "himpl",
            "#include <stdio.h>\nconst char *hook(void) { return \"impl\"; }\n\
             __attribute__((constructor)) static void c(void) { puts(\"ctor impl\"); }\n",
        ),
        ("x", "extern const char *use_hook(void);\nconst char *x(void) { return use_hook(); }\n"),
        ("fallback", "const char *fallback(void) { return \"fallback\"; }\n"),
    ] {
        case.write(&format!("{name}.c"), text);
        ok(Command::new("gcc").args(["-O1", "-c", &format!("{name}.c")]).current_dir(&case.dir), "gcc");
    }
    ok(Command::new("ar").args(["rcs", "libhook.a", "huser.o", "himpl.o"]).current_dir(&case.dir), "ar");
    case.write("grouphook.ld", "PROVIDE(hook = fallback);\n");
    let args = ["weakhook.o", "-Wl,--start-group", "grouphook.ld", "libhook.a", "x.o", "fallback.o", "-Wl,--end-group"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("fallback\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("fallback\n"),
        "the second group pass defines hook at the script before libhook.a is rescanned"
    );
}

/// Severity: rejection. Input: compiler-generated (a `gcc -flto`
/// `--gc-sections` build where a native driver object and a `-flto` HAL
/// object each have an unused function calling an unimplemented
/// `hal_util`, as embedded HAL libraries do, relying on section garbage
/// collection: `gcc -flto main.o drv.o hal.o -Wl,--gc-sections`; round-25
/// firmware-script fuzzer seed 2075 (riscv64 bare metal, cortex-m-rt style
/// `-T` script, `-ffunction-sections`), reduced; archives instead of
/// objects behave the same).
///
/// GNU ld reports an undefined symbol only for relocations it applies:
/// the plugin's generated code no longer references `hal_util` (the unused
/// IR function is gone) and the native reference lives in a section that
/// `--gc-sections` discards, so GNU ld 2.44 links and the program prints
/// `main`. bald's GNU personality refuses the link: "undefined symbol:
/// hal_util (strong reference from claimed IR) >>> referenced by drv.o",
/// charging the IR's pre-LTO reference to the native object's discarded
/// one. With only the IR reference, or only the native one, bald links.
/// Likely: crates/bald-elf-lto-diagnostics/src/lib.rs (`check` reports
/// surviving IR demands whenever some file has an undefined symbol of that
/// name, without asking whether that reference survives `--gc-sections`).
#[test]
fn gnu_lto_reference_and_a_collected_native_reference_are_not_an_undefined_error() {
    let Some(case) = Case::new() else {
        return;
    };
    if !have_gcc_lto(&case) {
        return;
    }
    case.write(
        "gcmain.c",
        "#include <stdio.h>\nextern void drv_init(void);\nextern void hal_init(void);\n\
         int main(void) { drv_init(); hal_init(); puts(\"main\"); return 0; }\n",
    );
    case.write("drv.c", "extern void hal_util(void);\nvoid drv_init(void) {}\nvoid drv_unused(void) { hal_util(); }\n");
    case.write("hal.c", "extern void hal_util(void);\nvoid hal_init(void) {}\nvoid hal_unused(void) { hal_util(); }\n");
    ok(
        Command::new("gcc").args(["-O1", "-ffunction-sections", "-c", "gcmain.c", "drv.c"]).current_dir(&case.dir),
        "gcc",
    );
    ok(
        Command::new("gcc").args(["-O1", "-flto", "-ffunction-sections", "-c", "hal.c"]).current_dir(&case.dir),
        "gcc -flto",
    );
    let args = ["-flto", "gcmain.o", "drv.o", "hal.o", "-Wl,--gc-sections"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("main\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("main\n"),
        "neither surviving reference to hal_util is applied, so nothing is undefined"
    );
}

/// Severity: runtime. Input: compiler-generated (a program calling `hook`,
/// an implicit script `EXTERN(hook); PROVIDE(hook = dflt);` (the
/// cortex-m-rt-style root-plus-default pair), a following `--as-needed`
/// library that implements `hook` and has a constructor, and `dflt` in a
/// later archive: `gcc main.o roots.ld -Wl,--as-needed libhook.so
/// libdflt.a`; round-25 PROVIDE fuzzer seed 80104 (riscv64, `-u p1` with
/// `PROVIDE(p1 = DEFINED(t0) ? t2 : t0)`), reduced; `-Wl,-u,hook` or
/// `--undefined=hook` instead of `EXTERN` behave the same).
///
/// At the script position `hook` is referenced but `dflt` is not yet
/// defined, so GNU ld takes the PROVIDE without defining `hook` there:
/// `libhook.so` then defines it and is needed (its constructor runs and
/// `hook` is exported in `.dynsym`), while the final value is still
/// `dflt`. GNU ld 2.44 prints `ctor libhook` and `dflt` and lists
/// `libhook.so` in DT_NEEDED. bald drops `libhook.so` (no constructor, no
/// DT_NEEDED, no export). Without the `EXTERN`/`-u` root (the program's
/// own reference only) bald matches GNU ld.
/// Likely: crates/bald-resolve-script-opening/src/lib.rs (a PROVIDE whose
/// name is also a command-line or `EXTERN` root is activated at its
/// opening without the operand-readiness check, so the later shared
/// definition is treated as unneeded).
#[test]
fn gnu_rooted_provide_with_a_later_operand_keeps_an_as_needed_definer() {
    if !have(&["readelf"]) {
        return;
    }
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "rootmain.c",
        "#include <stdio.h>\nextern const char *hook(void);\nint main(void) { puts(hook()); return 0; }\n",
    );
    case.write("dfltfn.c", "const char *dflt(void) { return \"dflt\"; }\n");
    case.write(
        "libhook.c",
        "#include <stdio.h>\nconst char *hook(void) { return \"libhook\"; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor libhook\"); }\n",
    );
    ok(Command::new("gcc").args(["-O1", "-c", "rootmain.c", "dfltfn.c"]).current_dir(&case.dir), "gcc");
    ok(
        Command::new("gcc")
            .args(["-O1", "-fPIC", "-shared", "libhook.c", "-o", "libhook.so", "-Wl,-soname,libhook.so"])
            .current_dir(&case.dir),
        "libhook.so",
    );
    ok(Command::new("ar").args(["rcs", "libdflt.a", "dfltfn.o"]).current_dir(&case.dir), "ar");
    case.write("roots.ld", "EXTERN(hook);\nPROVIDE(hook = dflt);\n");
    let args = ["rootmain.o", "roots.ld", "-Wl,--as-needed", "libhook.so", "-Wl,--no-as-needed", "libdflt.a"];
    let link = |linker: &str| {
        case.run(linker, &args).map(|run| {
            let dynamic = ok(Command::new("readelf").arg("-dW").arg(case.dir.join(format!("{linker}.out"))), "readelf");
            format!("{run}libhook.so needed: {}", String::from_utf8_lossy(&dynamic.stdout).contains("[libhook.so]"))
        })
    };
    let reference = link("ref");
    assert_eq!(reference.as_deref(), Ok("ctor libhook\ndflt\nlibhook.so needed: true"), "GNU ld 2.44");
    assert_eq!(link("bald"), reference, "dflt is undefined at the script, so libhook.so still defines hook there");
}
