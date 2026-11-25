#![cfg(target_os = "linux")]
//! Round-40 GNU-personality resolution and script-replay audit after the
//! round-39 repair batch (ASSERT demand, PROVIDE readiness, COMMON owners),
//! reduced to the inputs a project would ship.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn reference_gnu_ld() -> Option<PathBuf> {
    let path = PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld");
    path.exists().then_some(path)
}

/// A directory holding `ld`, for `gcc -B<dir>`.
fn linker_dir(root: &Path, name: &str, target: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("linker dir");
    std::os::unix::fs::symlink(target, dir.join("ld")).expect("symlink ld");
    dir
}

/// Writes `files` into a fresh directory, compiles every `.c` file with
/// `gcc -O1 -c` (`.fpic.c` files with `-fPIC`), runs `prepare` (archives,
/// shared libraries; `gcc` steps use GNU ld) and links `gcc <args>` with GNU
/// ld 2.44 and with bald. Returns, per linker, the program's output or `link
/// failed: <stderr>`.
fn gnu_and_bald(files: &[(&str, &str)], prepare: &[&[&str]], args: &[&str]) -> Option<[String; 2]> {
    if !tools(&["gcc", "ar"]) {
        return None;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write input");
        if let Some(stem) = name.strip_suffix(".c") {
            let mut cc = Command::new("gcc");
            cc.current_dir(dir).args(["-O1", "-c", name, "-o"]).arg(format!("{}.o", stem.trim_end_matches(".fpic")));
            if stem.ends_with(".fpic") {
                cc.arg("-fPIC");
            }
            run_ok(&mut cc, "gcc -c");
        }
    }
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    for step in prepare {
        let mut command = Command::new(step[0]);
        command.current_dir(dir).args(&step[1..]);
        if step[0] == "gcc" {
            command.arg(format!("-B{}", ref_dir.display()));
        }
        run_ok(&mut command, "prepare inputs");
    }
    let mut outputs = [String::new(), String::new()];
    for (slot, (side, ld_dir)) in outputs.iter_mut().zip([("ref", &ref_dir), ("bald", &bald_dir)]) {
        let exe = dir.join(format!("{side}.out"));
        let link = Command::new("gcc")
            .current_dir(dir)
            .env("BALD_CACHE", "0")
            .arg(format!("-B{}", ld_dir.display()))
            .args(args)
            .arg("-o")
            .arg(&exe)
            .output()
            .expect("spawn gcc");
        *slot = if link.status.success() {
            let run = Command::new(&exe).current_dir(dir).env("LD_LIBRARY_PATH", dir).output().expect("run");
            String::from_utf8_lossy(&run.stdout).into_owned()
        } else {
            format!("link failed: {}", String::from_utf8_lossy(&link.stderr))
        };
    }
    Some(outputs)
}

/// Severity: wrong-output (an extra archive member and its constructor;
/// with a strong member definition, a rejection: `duplicate symbol`).
/// Input: real-script (a board `vectors.ld` INSERT fragment, given with
/// `-T` before the BSP archive that carries a weak default `vector_table`,
/// with the application's own `vector_table` after it; the fragment checks
/// the table with an `ASSERT` inside its output section or stores its
/// address with `QUAD(vector_table)`; or a `stack.ld`-style `. = . +
/// __stack_size;` with a weak absolute default `__stack_size` in the
/// archive). Incomplete
/// repair of
/// audit36_script::gnu_implicit_script_assert_operand_does_not_extract_an_earlier_archive_member.
///
/// Rule (GNU ld 2.44, x86-64 and aarch64; -no-pie/-pie/-static/-shared; an
/// INSERT fragment, a full `-T` script or an implicit script with
/// SECTIONS): GNU ld's archive-demand pass (`open_input_bfds`) folds only
/// symbol assignments. An `ASSERT` or `. = ASSERT(...)` inside an output
/// section, any other assignment to `.` there (`. = . + size;`, `. =
/// ALIGN(expr);`), a data statement (`QUAD(sym)`, `LONG(sym)`) and an output
/// section address are not references when the archive is scanned, so
/// `libbsp.a(bsp.o)` stays out and GNU ld prints `ctor app`, `main` (with no
/// later definition it reports `undefined symbol `vector_table' referenced
/// in expression`). A top-level `ASSERT`, which the round-39 repair covers,
/// and a symbol assignment such as `x = vector_table;` in the section behave
/// alike in both linkers.
///
/// bald counts all of those expressions as archive demand (an in-section
/// `ASSERT` is parsed as `. = . + 0 * ASSERT(...)`): it extracts
/// `libbsp.a(bsp.o)` and prints `ctor bsp` before `ctor app` (with a strong
/// default it fails with `duplicate symbol: vector_table`).
///
/// Likely: `crates/bald-elf-expression-demand/src/lib.rs` `plan` (in GNU
/// mode `SecCommand::Assign` to `.`, `SecCommand::Data` and the output
/// section `addr`/`align`/`at` expressions feed `plan.reads`).
#[test]
fn gnu_output_section_expressions_other_than_symbol_assignments_are_not_archive_demand() {
    let table = |weak: &str, owner: &str| {
        format!(
            "#include <stdio.h>\n{weak}const char vector_table[16] = \"{owner}\";\n\
             __attribute__((constructor)) static void ctor_{owner}(void) {{ puts(\"ctor {owner}\"); }}\n"
        )
    };
    let size = |directive: &str, value: &str, owner: &str| {
        format!(
            "#include <stdio.h>\n__asm__(\"{directive} __stack_size\\n.set __stack_size, {value}\");\n\
             __attribute__((constructor)) static void ctor_{owner}(void) {{ puts(\"ctor {owner}\"); }}\n"
        )
    };
    let cases = [
        (
            "an ASSERT",
            ".vectors : { KEEP(*(.vectors)) ASSERT(vector_table != 0, \"no vector table\"); }",
            ".text",
            table("__attribute__((weak)) ", "bsp"),
            table("", "app"),
        ),
        (
            "a data statement",
            ".vectors : { KEEP(*(.vectors)) QUAD(vector_table) }",
            ".text",
            table("__attribute__((weak)) ", "bsp"),
            table("", "app"),
        ),
        (
            "a location-counter assignment",
            ".stack (NOLOAD) : { . = ALIGN(16); . = . + __stack_size; }",
            ".bss",
            size(".weak", "0x800", "bsp"),
            size(".globl", "0x1000", "app"),
        ),
    ];
    for (what, body, after, bsp, app) in cases {
        let script = format!("SECTIONS\n{{\n  {body}\n}}\nINSERT AFTER {after};\n");
        let Some([reference, bald]) = gnu_and_bald(
            &[
                ("board.ld", &script),
                ("bsp.c", &bsp),
                ("app.c", &app),
                ("main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n"),
            ],
            &[&["ar", "rcs", "libbsp.a", "bsp.o"]],
            &["-no-pie", "main.o", "-Wl,-T,board.ld", "libbsp.a", "app.o"],
        ) else {
            return;
        };
        assert_eq!(reference, "ctor app\nmain\n", "GNU ld 2.44 ({what})");
        assert_eq!(bald, reference, "{what} inside board.ld must not pull libbsp.a(bsp.o)");
    }
}

/// The `NEEDED` entries of `object`.
fn needed(object: &Path) -> Vec<String> {
    let out = run_ok(Command::new("readelf").arg("-dW").arg(object), "readelf -d");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1).and_then(|rest| rest.split(']').next()).map(str::to_owned))
        .collect()
}

/// Severity: wrong-output (an extra `DT_NEEDED`: a plugin GNU ld leaves
/// under-linked gains a dependency, and `ldd`/packaging tools see a library
/// GNU ld drops). Input: compiler-generated (found by re-running round-39
/// `cvz39.py` x86-64 LTO seed 1317, reduced; GCC 13 `-flto` and clang 18
/// LLVMgold, x86-64 and aarch64, behave the same). Libraries placed before
/// the objects (`LDFLAGS=-lfirst`) with Ubuntu's default `--as-needed`, and
/// a later shared library that was linked without its own dependency, give
/// this order. Incomplete repair of
/// audit36_gnures::gnu_lto_rescan_does_not_revisit_an_as_needed_library_before_the_ir_objects
/// (the reference there came from a regular object; here it comes from a
/// later shared library).
///
/// Rule (GNU ld 2.44): `gcc -shared -flto -Wl,--as-needed -lfirst m.o
/// -lplug u_ir.o`. When `libfirst.so` is read nothing references
/// `first_helper`, so it is not needed; the later `libplug.so`'s undefined
/// `first_helper` does not bring it back, and the LTO plugin's rescan after
/// code generation starts at the first claimed IR file (`u_ir.o`, unrelated
/// to either library), so it never returns to `libfirst.so`. The output's
/// only `DT_NEEDED` is `libplug.so`. With `u_ir.o` compiled natively bald
/// agrees.
///
/// bald, with any IR object on the line (before or after `m.o`), records
/// `libfirst.so` in `DT_NEEDED` as well: the GNU-mode plugin-time
/// `--as-needed` demand counts a later shared library's undefined symbol as
/// demanding the earlier, already-dropped library.
///
/// Likely: `crates/bald-link-lto-plugin/src/runtime.rs` with
/// `crates/bald-resolve-extract-demand` (`demanded`: DSO references after an
/// as-needed library).
#[test]
fn gnu_lto_rescan_does_not_revisit_an_as_needed_library_for_a_later_shared_library_reference() {
    if !tools(&["gcc", "readelf"]) {
        return;
    }
    if !Command::new("gcc")
        .arg("-print-file-name=liblto_plugin.so")
        .output()
        .is_ok_and(|out| out.status.success() && Path::new(String::from_utf8_lossy(&out.stdout).trim()).is_absolute())
    {
        eprintln!("skipping: no GCC LTO plugin");
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        ("first.c", "int first_helper(void) { return 1; }\nint first_fn(void) { return 7; }\n"),
        ("plug.c", "int first_helper(void);\nint plugin_fn(void) { return first_helper() + 1; }\n"),
        ("m.c", "int plugin_fn(void);\nint entry(void) { return plugin_fn(); }\n"),
        ("u.c", "int unrelated(void) { return 1; }\n"),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write input");
    }
    let gcc = |args: &[&str]| run_ok(Command::new("gcc").current_dir(dir).args(args), "gcc");
    gcc(&["-O1", "-fPIC", "-shared", "first.c", "-o", "libfirst.so"]);
    gcc(&["-O1", "-fPIC", "-shared", "plug.c", "-o", "libplug.so"]);
    gcc(&["-O1", "-fPIC", "-c", "m.c"]);
    gcc(&["-O1", "-fPIC", "-flto", "-c", "u.c", "-o", "u_ir.o"]);
    let mut outputs = Vec::new();
    for (side, ld) in [("ref", reference), ("bald", bald_executable())] {
        let ld_dir = linker_dir(dir, side, &ld);
        let out = dir.join(format!("{side}.so"));
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .arg(format!("-B{}/", ld_dir.display()))
                .args(["-O1", "-shared", "-flto", "-L.", "-Wl,--as-needed", "-lfirst", "m.o", "-lplug", "u_ir.o", "-o"])
                .arg(&out),
            "gcc -shared",
        );
        outputs.push(needed(&out));
    }
    assert_eq!(outputs[0], ["libplug.so"], "GNU ld 2.44");
    assert_eq!(outputs[1], outputs[0], "libfirst.so stays unneeded after the LTO rescan");
}

/// Severity: runtime (the program calls the static library's compat
/// definition instead of the shared library's, and runs the member's
/// constructor; with no shared definition bald links what GNU ld rejects).
/// Input: compiler-generated (a static library whose member defines its
/// function through `.symver f0_v2, f0@@V2`, as versioned libraries'
/// static builds do, given before the objects as `LDLIBS` often is; found
/// by re-running round-39 `cvz39.py` x86-64 seed 390 (`undefined symbol:
/// h0@V1 referenced by libA1.a(e0.o)`), reduced; aarch64 behaves the same,
/// and so does `f0@@V1` or any other default version).
///
/// Rule (GNU ld 2.44): an archive is searched only where it appears on the
/// command line (outside a group). `gcc -no-pie liba.a m.o -ld x.o`: when
/// `liba.a` is read nothing is undefined, so `a.o` stays out; `m.o` calls
/// `lib_init` from `libd.so`, and `x.o`'s later call to `f0` binds to
/// `libd.so`'s `f0`. GNU ld prints `lib_init`, `f0 lib`. With a plain `f0`
/// in `a.o`, or a non-default `f0@V2`, bald agrees.
///
/// bald goes back to the earlier archive for the default-version
/// definition: it extracts `liba.a(a.o)`, runs its constructor and binds
/// `f0` to it, printing `ctor archive`, `lib_init`, `f0 archive`. (Related
/// to, but not the same path as, the open
/// audit39_gnures::gnu_as_needed_library_read_before_a_symver_default_definition_stays_needed,
/// where the default-version twin is counted too early for `--as-needed`;
/// here it reopens an archive that was already passed.)
///
/// Likely: `crates/bald-resolve-symver` (the default-version twin of a
/// lazy archive definition) as seen by the archive scan in
/// `crates/bald-resolve-extract-*` / `crates/bald-resolve-scan-order`.
#[test]
fn gnu_earlier_archive_is_not_reopened_for_a_symver_default_definition() {
    let Some([reference, bald]) = gnu_and_bald(
        &[
            (
                "d.fpic.c",
                "#include <stdio.h>\nvoid f0(void) { puts(\"f0 lib\"); }\nvoid lib_init(void) { puts(\"lib_init\"); }\n",
            ),
            ("d.map", "V1 { global: *; };\nV2 { global: f*; } V1;\n"),
            (
                "a.c",
                "#include <stdio.h>\nvoid f0_v2(void) { puts(\"f0 archive\"); }\n\
                 __asm__(\".symver f0_v2, f0@@V2\");\n\
                 __attribute__((constructor)) static void ctor_a(void) { puts(\"ctor archive\"); }\n",
            ),
            ("m.c", "void lib_init(void);\nvoid use(void);\nint main(void) { lib_init(); use(); return 0; }\n"),
            ("x.c", "void f0(void);\nvoid use(void) { f0(); }\n"),
        ],
        &[
            &["gcc", "-shared", "d.o", "-Wl,--version-script=d.map", "-Wl,-soname,libd.so", "-o", "libd.so"],
            &["ar", "rcs", "liba.a", "a.o"],
        ],
        &["-no-pie", "-L.", "liba.a", "m.o", "-ld", "x.o"],
    ) else {
        return;
    };
    assert_eq!(reference, "lib_init\nf0 lib\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "liba.a was passed before anything referenced f0");
}

/// Severity: rejection. Input: real-script (a board's complete `-T` script,
/// a copy of `ld --verbose` that sets the usual overridable default
/// `__stack_size = DEFINED(__stack_size) ? __stack_size : 0x800;`, given
/// after a component's `stack.ld` INSERT fragment that supplies
/// `PROVIDE(__stack_size = app_stack_size);` from the application's
/// configuration archive); found by fresh `scrfz36`/`fz37` fuzzing, seed
/// 600135, reduced (seeds 360014 and 530109 replayed from earlier rounds
/// fail in the same INSERT-fragment-then-full-script order, with a wrong
/// archive member and another rejection).
///
/// Rule (GNU ld 2.44, x86-64; -no-pie/-pie/-static): `gcc main.o
/// -Wl,-T,stack.ld -Wl,-T,board.ld libcfg.a` (GNU ld only accepts the
/// fragment before the full script it inserts into). `__stack_size` is
/// referenced (by `main.o` and by the board script's own `DEFINED`
/// default), so the fragment's PROVIDE is taken and its operand
/// `app_stack_size` is demand when `libcfg.a` is scanned: `cfg.o` is
/// extracted, and GNU ld prints `ctor cfg`, `stack=0x1000`. With the
/// PROVIDE in an implicit script instead of the INSERT fragment both
/// linkers agree.
///
/// bald fails with `the assignment to `__stack_size`: linker script:
/// undefined symbol `app_stack_size` in a script expression`: the
/// fragment's PROVIDE operand is not archive demand once the later full
/// script assigns the same name.
///
/// Likely: `crates/bald-elf-expression-demand/src/lib.rs` (`definitions`
/// cursor positions for a name assigned in an INSERT fragment and in the
/// full script) / `crates/bald-resolve-script-opening/src/lib.rs`.
#[test]
fn gnu_insert_fragment_provide_before_a_full_script_default_is_archive_demand() {
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let verbose = run_ok(Command::new(&reference).arg("--verbose"), "ld --verbose");
    let text = String::from_utf8_lossy(&verbose.stdout);
    let parts: Vec<&str> = text.split("==================================================").collect();
    assert!(parts.len() >= 3, "ld --verbose prints its default script");
    let default: String =
        parts[1].lines().filter(|line| !line.contains("SEARCH_DIR")).map(|line| format!("{line}\n")).collect();
    assert!(default.contains("\nSECTIONS\n{\n"), "default script layout");
    let board = default.replacen(
        "\nSECTIONS\n{\n",
        "\n__stack_size = DEFINED(__stack_size) ? __stack_size : 0x800;\nSECTIONS\n{\n",
        1,
    );
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("board.ld", &board),
            (
                "stack.ld",
                "PROVIDE(__stack_size = app_stack_size);\nSECTIONS\n{\n  .stack (NOLOAD) : { . = ALIGN(16); . += \
                 __stack_size; }\n}\nINSERT AFTER .bss;\n",
            ),
            (
                "cfg.c",
                "#include <stdio.h>\n__asm__(\".globl app_stack_size\\n.set app_stack_size, 0x1000\");\n\
                 __attribute__((constructor)) static void ctor_cfg(void) { puts(\"ctor cfg\"); }\n",
            ),
            (
                "main.c",
                "#include <stdio.h>\nextern char __stack_size[];\n\
                 int main(void) { printf(\"stack=%#lx\\n\", (unsigned long)__stack_size); return 0; }\n",
            ),
        ],
        &[&["ar", "rcs", "libcfg.a", "cfg.o"]],
        &["-no-pie", "main.o", "-Wl,-T,stack.ld", "-Wl,-T,board.ld", "libcfg.a"],
    ) else {
        return;
    };
    assert_eq!(reference, "ctor cfg\nstack=0x1000\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "stack.ld's PROVIDE operand pulls libcfg.a(cfg.o)");
}

/// Severity: rejection. Input: real-script (a project `INSERT AFTER
/// .rodata` fragment for a hook table whose end is aligned after the
/// collected entries, `.hooks : { __hooks_start = .; KEEP(*(.hooks)) . =
/// ALIGN(16); __hooks_end = .; }`, linked statically while no object
/// contributes a hook yet); found by fresh `scrfz36`/`fz37` fuzzing, seed
/// 600084 (`-static-pie`, `.extra1 : { *(.extra1) . = ALIGN(0x10); }`),
/// reduced.
///
/// Rule (GNU ld 2.44, x86-64; `-static` and `-static-pie`; the `ALIGN`
/// before or after the inputs, `KEEP` or not): the section has no input,
/// so it is empty and GNU ld links; the program prints `main`. aarch64
/// and riscv64 static links, x86-64 `-pie`/`-no-pie`, insertion after
/// `.text`, `.eh_frame`, `.data` or `.bss`, and a body with data after the
/// `ALIGN` all link in bald too. (Not
/// audit38_script::gnu_relro_insert_with_an_align_after_its_inputs_settles:
/// the section here is outside RELRO, the output is static, and the error
/// differs; `INSERT AFTER .tbss` fails with that test's `INSERT addresses
/// and program headers do not settle` instead.)
///
/// bald refuses the link: `the script's symbols do not settle: their
/// expressions keep changing each other`.
///
/// Likely: `crates/bald-layout-insert-contract/src/lib.rs` (`empty_label` /
/// `packing_alignment` for an empty description whose body is only an
/// `ALIGN`) / `crates/bald-layout-script-pass` (the settling loop).
#[test]
fn gnu_static_empty_insert_section_with_an_align_after_rodata_settles() {
    if !Path::new("/usr/lib/x86_64-linux-gnu/libc.a").exists() {
        eprintln!("skipping: no static libc");
        return;
    }
    let Some([reference, bald]) = gnu_and_bald(
        &[
            (
                "hooks.ld",
                "SECTIONS\n{\n  .hooks : { __hooks_start = .; KEEP(*(.hooks)) . = ALIGN(16); __hooks_end = .; }\n}\n\
                 INSERT AFTER .rodata;\n",
            ),
            ("main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n"),
        ],
        &[],
        &["-static", "main.o", "-Wl,-T,hooks.ld"],
    ) else {
        return;
    };
    assert_eq!(reference, "main\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "an empty .hooks with a trailing ALIGN after .rodata links statically");
}
