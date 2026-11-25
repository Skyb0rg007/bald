#![cfg(target_os = "linux")]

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

/// GNU ld folds a plain script assignment at its command-line position
/// (`open_input_bfds`), but `exp_fold_tree` only defines the name there
/// when the expression is valid, or fakes a zero for a name that is still
/// `bfd_link_hash_new`. `hook` is already referenced (undefined) and
/// `default_hook` is not yet defined, so nothing is defined: the later
/// `libuser.a(user.o)` is extracted for `hook` (its constructor runs), and
/// in the final pass `DEFINED(hook)` is true, so `hook` keeps the user
/// override. GNU ld 2.44 prints `ctor user` and `7005`; even the plain
/// alias `hook = default_hook;` extracts the member (`ctor user`, `6`).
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

/// GNU ld folds the PROVIDE at its position, where `hook` is referenced and
/// undefined, and in the final pass evaluates `DEFINED(hook)` against the
/// symbol table: the later regular object `user.o` defines `hook`, so the
/// value is `hook` itself and the user's override wins. GNU ld 2.44 prints
/// `ctor user` and `7005`. A plain assignment of the same form keeps
/// `7005`.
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

/// GNU ld folds the statement at its command-line position and evaluates only the
/// branch the condition selects: `hook` (respectively `impl`) is already defined
/// there, so `fallback` is never looked up, creates no undefined reference, and
/// `libfb.a(fb.o)` is not extracted. GNU ld 2.44 prints only `ctor user` and `7005` /
/// `105`.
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

/// At the script position `platform_hook` is referenced and undefined, so
/// GNU ld's PROVIDE defines it; `libplat.so` then satisfies nothing, is
/// dropped by `--as-needed` together with its references, and nothing asks
/// for `core_hook`. GNU ld 2.44 prints only `main`, with no `libplat.so` in
/// DT_NEEDED. With an object defining `platform_hook` instead of the
/// PROVIDE, bald matches GNU ld.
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

/// GNU ld folds the PROVIDE at its position in the group's first pass:
/// `board_hook` is referenced and undefined, so the PROVIDE is taken
/// (`etree_provided`), and its read of `default_hook` makes the group
/// rescan extract `dflt.o`, then `board.o` for `board_setup`. `board.o`'s
/// `board_hook` arrives after the PROVIDE was taken and does not replace
/// it: GNU ld 2.44 prints `default_hook`. Outside a group (`main.o hooks.ld
/// libboard.a`) or with the script first in the group, bald matches GNU ld.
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

/// GNU ld parses each `-T` script at its own command-line position: the
/// full script's PROVIDE comes after `libboard.a`, whose `board.o` (pulled
/// for `board_init`) already defines `board_hook`, so the PROVIDE is not
/// taken and the program calls the library's `board_hook` (GNU ld 2.44
/// prints `board_hook`). Without the earlier `INSERT` fragment, with an
/// implicit assignment script in its place, or with the PROVIDE in a
/// second `INSERT` script instead of a full one, bald matches GNU ld.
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

/// At the script position `libhook.a(hookimpl.o)` has already been
/// extracted for `hook`, so GNU ld's PROVIDE sees a defined name and is not
/// taken: GNU ld 2.44 prints `libhook util`. The self-default form
/// `PROVIDE(hook = DEFINED(hook) ? hook : 0);` gives `hook` the value 0
/// (crash), and an RHS naming an undefined symbol is refused. Only an
/// extracted IR member after the script triggers it: with a native
/// `libutil.a`, an IR member before the script, or `hook` in a plain
/// object, bald matches GNU ld.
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

/// GNU ld re-walks every statement of a group on each pass, the script's
/// PROVIDE included: in the first pass `hook` is referenced but `fallback`
/// is not yet defined, so nothing is defined; in the second pass
/// `fallback` is defined and the PROVIDE defines `hook` before `libhook.a`
/// is rescanned, so `user.o` (pulled for `x.o`'s reference) finds `hook`
/// defined and `impl.o` stays out. GNU ld 2.44 prints only `fallback`.
/// With `x.o` before the group (so `user.o` is pulled in the first pass)
/// both linkers extract `impl.o`.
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

/// GNU ld reports an undefined symbol only for relocations it applies: the
/// plugin's generated code no longer references `hal_util` (the unused IR
/// function is gone) and the native reference lives in a section that
/// `--gc-sections` discards, so GNU ld 2.44 links and the program prints
/// `main`.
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

/// At the script position `hook` is referenced but `dflt` is not yet
/// defined, so GNU ld takes the PROVIDE without defining `hook` there:
/// `libhook.so` then defines it and is needed (its constructor runs and
/// `hook` is exported in `.dynsym`), while the final value is still
/// `dflt`. GNU ld 2.44 prints `ctor libhook` and `dflt` and lists
/// `libhook.so` in DT_NEEDED. Without the `EXTERN`/`-u` root (the
/// program's own reference only) bald matches GNU ld.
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
