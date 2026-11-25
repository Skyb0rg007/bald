#![cfg(target_os = "linux")]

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

/// Writes `files` into a fresh directory, compiles every `.c` file there with
/// `gcc -O1 -c` (`.fpic.c` files with `-fPIC`), runs `prepare` (archives,
/// shared libraries) and links `gcc -no-pie main.o <args>` with GNU ld 2.44
/// and with bald. Returns, per linker, the program's output or `link failed:
/// <stderr>`.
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
            .args(["-no-pie", "main.o"])
            .args((side == "bald").then_some("-Wl,--personality=gnu"))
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

/// Rule (GNU ld 2.44, x86-64, aarch64 and riscv64; -no-pie/-pie/-static;
/// the `--defsym` before, between or after the scripts; with or without an
/// INSERT script): the link succeeds; the `--defsym` overrides
/// `__stack_size` and the program prints `stack=0x1000 heap=0x400`.
#[test]
fn gnu_implicit_scripts_with_provide_and_assert_link_next_to_a_defsym() {
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("defaults.ld", "PROVIDE(__stack_size = 0x800);\n"),
            ("heap.ld", "PROVIDE(__heap_size = 0x400);\nASSERT(__heap_size >= 0x100, \"heap too small\");\n"),
            (
                "main.c",
                "#include <stdio.h>\nextern char __stack_size[], __heap_size[];\n\
                 int main(void) { printf(\"stack=%#lx heap=%#lx\\n\", (unsigned long)__stack_size, \
                 (unsigned long)__heap_size); return 0; }\n",
            ),
        ],
        &[],
        &["-Wl,defaults.ld", "-Wl,heap.ld", "-Wl,--defsym=__stack_size=0x1000"],
    ) else {
        return;
    };
    assert_eq!(reference, "stack=0x1000 heap=0x400\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "bald must link the two implicit scripts next to a --defsym");
}

/// GNU ld 2.44, x86-64 and aarch64; -no-pie/-pie/-static: an `ASSERT`
/// expression's names are not archive demand. `gcc main.o libdefaults.a
/// app.o -Wl,checks.ld`: nothing references `heap_size` when `libdefaults.a`
/// is scanned, `app.o` defines it, and the member stays out: GNU ld prints
/// `ctor app`, `main`. (With `checks.ld` before the archive and no other
/// definition GNU ld reports the name undefined in the expression; an
/// `INSERT` script's `ASSERT` and a plain `x = heap_size;` behave alike in
/// both linkers.)
#[test]
fn gnu_implicit_script_assert_operand_does_not_extract_an_earlier_archive_member() {
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("checks.ld", "ASSERT(heap_size != 0, \"heap_size must be set\");\n"),
            (
                "defaults.c",
                "#include <stdio.h>\nchar heap_size[16] = \"defaults\";\n\
                 __attribute__((constructor)) static void ctor_defaults(void) { puts(\"ctor defaults\"); }\n",
            ),
            (
                "app.c",
                "#include <stdio.h>\nchar heap_size[16] = \"app\";\n\
                 __attribute__((constructor)) static void ctor_app(void) { puts(\"ctor app\"); }\n",
            ),
            ("main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n"),
        ],
        &[&["ar", "rcs", "libdefaults.a", "defaults.o"]],
        &["libdefaults.a", "app.o", "-Wl,checks.ld"],
    ) else {
        return;
    };
    assert_eq!(reference, "ctor app\nmain\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "an ASSERT operand must not pull libdefaults.a(defaults.o)");
}

/// Rule (GNU ld 2.44, x86-64; implicit script or INSERT fragment; chain in
/// either order; with or without --as-needed): nothing in the link
/// references `irq_handler`, so its PROVIDE is not taken, `default_handler`
/// is never referenced and neither PROVIDE is evaluated: GNU ld links and
/// the program prints `main` (when an object does reference `irq_handler`,
/// GNU ld takes the PROVIDE over the library's definition and reports
/// `board_handler` undefined, as bald does).
#[test]
fn gnu_provide_chain_whose_head_only_a_shared_library_defines_stays_inactive() {
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("defaults.ld", "PROVIDE(default_handler = board_handler);\nPROVIDE(irq_handler = default_handler);\n"),
            ("irq.fpic.c", "void irq_handler(void) {}\n"),
            ("main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n"),
        ],
        &[&["gcc", "-shared", "-o", "libirq.so", "irq.o", "-Wl,-soname,libirq.so"]],
        &["-Wl,defaults.ld", "libirq.so"],
    ) else {
        return;
    };
    assert_eq!(reference, "main\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "an unreferenced chain head defined by libirq.so leaves the chain inactive");
}

/// GNU ld 2.44, x86-64 and aarch64: `gcc main.o
/// -Wl,--defsym=__stack_size=0x1000 -Wl,checks.ld -Wl,-T,stack.ld`. The
/// INSERT moves the statements before it, in their order, behind `.bss`;
/// `__stack_size` is assigned before the `ASSERT` runs, so
/// `DEFINED(__stack_size)` is true and GNU ld links (the program prints
/// `stack=0x1000`). The same `DEFINED` in an assignment (`x =
/// DEFINED(__stack_size) ?
#[test]
fn gnu_assert_moved_by_an_insert_sees_an_earlier_defsym_as_defined() {
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("checks.ld", "ASSERT(DEFINED(__stack_size), \"__stack_size must be set\");\n"),
            (
                "stack.ld",
                "SECTIONS\n{\n  .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; }\n}\nINSERT AFTER .bss;\n",
            ),
            (
                "main.c",
                "#include <stdio.h>\nextern char __stack_size[];\n\
                 int main(void) { printf(\"stack=%#lx\\n\", (unsigned long)__stack_size); return 0; }\n",
            ),
        ],
        &[],
        &["-Wl,--defsym=__stack_size=0x1000", "-Wl,checks.ld", "-Wl,-T,stack.ld"],
    ) else {
        return;
    };
    assert_eq!(reference, "stack=0x1000\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "DEFINED in the moved ASSERT sees the earlier --defsym");
}

/// Rule (GNU ld 2.44, x86-64; -no-pie/-static; also with an INSERT fragment
/// `SECTIONS { .extra : { *(.extra) v0 = sym; } } INSERT AFTER .text;` in
/// place of the full script): `gcc main.o -Wl,-T,board.ld -Wl,checks.ld
/// libbsp.a`. The full script's expression references `vector_table`, so
/// `libbsp.a(bsp.o)` is extracted when the archive is scanned; GNU ld links
/// and prints `ctor bsp`, `main`.
#[test]
fn gnu_assert_only_implicit_script_after_a_full_script_keeps_its_archive_demand() {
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
    let board = default.replacen("\nSECTIONS\n{\n", "\n__vectors = vector_table;\nSECTIONS\n{\n", 1);
    let Some([reference, bald]) = gnu_and_bald(
        &[
            ("board.ld", &board),
            ("checks.ld", "ASSERT(SIZEOF(.text) > 0, \"no code\");\n"),
            (
                "bsp.c",
                "#include <stdio.h>\nconst char vector_table[16] = \"bsp\";\n\
                 __attribute__((constructor)) static void ctor_bsp(void) { puts(\"ctor bsp\"); }\n",
            ),
            ("main.c", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n"),
        ],
        &[&["ar", "rcs", "libbsp.a", "bsp.o"]],
        &["-Wl,-T,board.ld", "-Wl,checks.ld", "libbsp.a"],
    ) else {
        return;
    };
    assert_eq!(reference, "ctor bsp\nmain\n", "GNU ld 2.44");
    assert_eq!(bald, reference, "checks.ld must not drop board.ld's reference to vector_table");
}

/// Rule (GNU ld 2.44, x86-64 and aarch64; implicit script, full `-T` script
/// or `--defsym=__heap_start=board_heap`; the definer an object or archive
/// member after the scripts): a plain assignment is folded at its
/// command-line position and only defines its name when its operands are
/// defined there. `board_heap` is not loaded yet, so `__heap_start` is
/// still undefined (and referenced) when `sdk.ld` is opened: the PROVIDE is
/// taken, and as the later statement it gives the final value. GNU ld
/// prints `heap=default`. (With `board.o` before `board.ld` both linkers
/// print `heap=board`.)
///
/// Regression: final PROVIDE activation must preserve ordered extraction
/// proofs even when an earlier same-name assignment could not fold yet.
#[test]
fn gnu_provide_after_an_assignment_with_a_later_operand_is_taken() {
    let files = [
        ("board.ld", "__heap_start = board_heap;\n"),
        ("sdk.ld", "PROVIDE(__heap_start = default_heap);\n"),
        ("board.c", "char board_heap[64];\n"),
        ("dflt.c", "char default_heap[64];\n"),
        (
            "main.c",
            "#include <stdio.h>\nextern char __heap_start[], board_heap[], default_heap[];\n\
             int main(void) { printf(\"heap=%s\\n\", __heap_start == board_heap ? \"board\" : \
             __heap_start == default_heap ? \"default\" : \"other\"); return 0; }\n",
        ),
    ];
    for assignment in ["-Wl,board.ld", "-Wl,--defsym=__heap_start=board_heap"] {
        for archive in [false, true] {
            for early in [false, true] {
                let archive_command = ["ar", "crs", "libboard.a", "board.o"];
                let prepare: &[&[&str]] = if archive { &[&archive_command] } else { &[] };
                let operand = if archive { "libboard.a" } else { "board.o" };
                let args = if early {
                    [operand, assignment, "-Wl,sdk.ld", "dflt.o"]
                } else {
                    [assignment, "-Wl,sdk.ld", "dflt.o", operand]
                };
                let Some([reference, bald]) = gnu_and_bald(&files, prepare, &args) else {
                    return;
                };
                let expected = if early { "heap=board\n" } else { "heap=default\n" };
                assert_eq!(reference, expected, "GNU ld 2.44: {args:?}");
                assert_eq!(bald, reference, "PROVIDE observes the preceding assignment's operand readiness: {args:?}");
            }
        }
    }
}
