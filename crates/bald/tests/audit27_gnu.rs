#![cfg(target_os = "linux")]
//! Round-27 audit: neighbours of the GNU PROVIDE / DEFINED / root-library repairs (e080c225c, ecd661f83, c715c2e13).

use std::path::PathBuf;
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;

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

/// A scratch directory with `bald/ld` and `ref/ld` (GNU ld 2.44) for `gcc -B`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Option<Self> {
        if !have(&["gcc"]) {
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

    fn lto(&self) -> bool {
        self.write("probe.c", "int probe(void) { return 0; }\n");
        let ok = Command::new("gcc")
            .args(["-flto", "-c", "probe.c", "-o", "probe.o"])
            .current_dir(&self.dir)
            .output()
            .is_ok_and(|out| out.status.success());
        if !ok {
            eprintln!("skipping: gcc -flto unavailable");
        }
        ok
    }

    /// Link with `gcc -B<linker>/` and run the program.
    fn run(&self, linker: &str, args: &[&str]) -> Result<String, String> {
        let exe = self.dir.join(format!("{linker}.out"));
        let result = Command::new("gcc")
            .arg(format!("-B{}/", self.dir.join(linker).display()))
            .args(args)
            .arg("-o")
            .arg(&exe)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        if !result.status.success() {
            return Err(String::from_utf8_lossy(&result.stderr).into_owned());
        }
        let run = Command::new(&exe).current_dir(&self.dir).env("LD_LIBRARY_PATH", &self.dir).output().unwrap();
        assert!(run.status.success(), "{linker} runtime failed: {run:?}");
        Ok(String::from_utf8_lossy(&run.stdout).into_owned())
    }
}

/// Severity: wrong-output. Input: realistic script (the heap-default idiom
/// of `audit25_native::gnu_defsym_over_an_object_definition_keeps_the_script_provide_inactive` -
/// a script `PROVIDE(heap_base = small_heap);` and a later
/// `-Wl,--defsym=heap_base=big_heap` - in a `gcc -flto` build where the
/// object that defines `heap_base` itself is an IR object; found probing
/// c715c2e13 with LTO inputs; clang `-flto` (LLVMgold), a plain override
/// script `heap_base = big_heap;` instead of the `--defsym`, and aarch64
/// GNU ld 2.44 behave the same).
///
/// GNU ld's PROVIDE defines its name only when it is referenced and not
/// defined by a regular object. The IR object `own.o` defines `heap_base`
/// (and so does its LTO replacement), so the PROVIDE never fires and the
/// `--defsym` replaces the object's definition: GNU ld 2.44 prints `big`
/// for both the `INSERT` script and an implicit script whose PROVIDE
/// names an undefined symbol (`PROVIDE(heap_base = board_heap);`). c715c2e13
/// keeps the PROVIDE inactive only when the displaced definition is a
/// native section, COMMON or absolute one. With the definition in an IR
/// object bald still activates the PROVIDE: the `INSERT` link prints
/// `small` and the implicit one is refused "undefined symbol `board_heap`
/// in a script expression". With a native `own.o` both linkers print `big`.
/// Likely: crates/bald-resolve-defsym/src/explicit.rs (`inject`: the
/// displaced-definition check consults `originals`, which holds no
/// section definition for a name an IR object defines before LTO).
#[test]
fn gnu_defsym_over_an_ir_object_definition_keeps_the_script_provide_inactive() {
    let Some(case) = Case::new() else {
        return;
    };
    if !case.lto() {
        return;
    }
    case.write(
        "main.c",
        "#include <stdio.h>\nextern char heap_base[], big_heap[], small_heap[];\n\
         int main(void) { puts(heap_base == big_heap ? \"big\" : heap_base == small_heap ? \"small\" : \"own\"); return 0; }\n",
    );
    case.write("pools.c", "char big_heap[16], small_heap[16];\n");
    case.write("own.c", "char heap_base[16];\n");
    case.gcc(&["-O1", "-c", "main.c", "pools.c"]);
    case.gcc(&["-O1", "-flto", "-c", "own.c"]);
    case.write(
        "heap.ld",
        "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n  PROVIDE(heap_base = small_heap);\n}\nINSERT AFTER .text;\n",
    );
    case.write("board.ld", "PROVIDE(heap_base = board_heap);\n");
    let forms: [&[&str]; 2] = [
        &["-flto", "main.o", "pools.o", "own.o", "-Wl,-T,heap.ld", "-Wl,--defsym=heap_base=big_heap"],
        &["-flto", "main.o", "pools.o", "own.o", "board.ld", "-Wl,--defsym=heap_base=big_heap"],
    ];
    for args in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok("big\n"), "GNU ld 2.44: {args:?}");
    }
    for args in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok("big\n"),
            "{args:?}: the IR object own.o defines heap_base, so the PROVIDE stays inactive and the --defsym wins"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (the override-or-default
/// idiom `PROVIDE(p0 = DEFINED(p0) ? p0 : t3);` in a script passed ahead
/// of the objects, as `LDFLAGS` are - `gcc -Wl,-T,defaults.ld main.o b.o
/// libs1.so` with an `INSERT` script, or `gcc defaults.ld main.o ...` with an
/// implicit one - and a shared library that also defines `p0`; round-27
/// PROVIDE fuzzer seed 271363 (x86-64: `p1 = DEFINED(p1) ? p1 : p2;` read
/// before any reference to `p1`, both names from a shared library, bald
/// segfault) led here while probing e080c225c; `PROVIDE_HIDDEN`,
/// `--as-needed`, `-no-pie` and aarch64 GNU ld 2.44 behave the same).
///
/// This is the round-23 rule of
/// `audit23_provide::gnu_self_defined_provide_before_a_defining_library_takes_its_default`
/// with the script before the first reference: GNU ld's ELF PROVIDE
/// overrides a definition that only a shared library supplies (the symbol
/// is referenced by `main.o` and not defined by a regular object), and in
/// the final pass `DEFINED(p0)` is false because no earlier statement
/// defined it, so `p0` becomes `t3`. GNU ld 2.44 prints `main`, `t3@b_t3`
/// wherever the script is placed. bald gets this right with the script
/// after `main.o`, but with the script first it defines `p0` as the
/// absolute value 0 (`nm`: `0 A p0`): `main` calls address 0 and crashes.
/// Likely: crates/bald-layout-script-state/src/lib.rs (`LayoutEnv::defined`:
/// the positional DEFINED(self) guard requires `provided_at` facts, which a
/// script read before any reference to its name does not record, so the
/// later library's definition makes `DEFINED(p0)` true and `p0` reads its
/// own placeholder).
#[test]
fn gnu_self_defined_provide_ahead_of_the_objects_takes_its_default_over_a_library() {
    let Some(case) = Case::new() else {
        return;
    };
    case.write(
        "main.c",
        "#include <stdio.h>\nextern void p0(void);\nint main(void) { puts(\"main\"); p0(); return 0; }\n",
    );
    case.write("b.c", "#include <stdio.h>\nvoid t3(void) { puts(\"t3@b_t3\"); }\n");
    case.write("s1.c", "#include <stdio.h>\nvoid p0(void) { puts(\"p0@s1\"); }\n");
    case.gcc(&["-O1", "-c", "main.c", "b.c"]);
    case.gcc(&["-O1", "-fPIC", "-shared", "s1.c", "-o", "libs1.so", "-Wl,-soname,libs1.so"]);
    case.write("defaults.ld", "PROVIDE(p0 = DEFINED(p0) ? p0 : t3);\n");
    case.write(
        "ins.ld",
        "SECTIONS\n{\n  .text.extra : { *(.text.extra) }\n  PROVIDE(p0 = DEFINED(p0) ? p0 : t3);\n}\nINSERT AFTER .text;\n",
    );
    let forms: [&[&str]; 3] = [
        &["-Wl,-T,ins.ld", "main.o", "b.o", "libs1.so", "-Wl,-rpath,$ORIGIN"],
        &["defaults.ld", "main.o", "b.o", "libs1.so", "-Wl,-rpath,$ORIGIN"],
        &["main.o", "defaults.ld", "b.o", "libs1.so", "-Wl,-rpath,$ORIGIN"],
    ];
    for args in forms {
        assert_eq!(case.run("ref", args).as_deref(), Ok("main\nt3@b_t3\n"), "GNU ld 2.44: {args:?}");
    }
    for args in forms {
        assert_eq!(
            case.run("bald", args).as_deref(),
            Ok("main\nt3@b_t3\n"),
            "{args:?}: no earlier statement defines p0, so DEFINED(p0) is false and the PROVIDE binds t3"
        );
    }
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` build that
/// mixes LTO and non-LTO objects - `gcc -flto main.o ir1.o native.o
/// defaults.ld ir2.o`, with `native.o` defining the hook `p1` and the
/// implicit script supplying the fallback `PROVIDE(p1 = t2);`; re-running
/// the round-25 native PROVIDE fuzzer, seed 250017 (riscv64; the native
/// definer and an IR member come from one archive, the IR member pulled in
/// the archive's rescan), reduced; an `INSERT` script, `PROVIDE_HIDDEN`, `-static`,
/// clang `-flto` (LLVMgold) and aarch64 GNU ld 2.44 behave the same).
///
/// GNU ld evaluates the PROVIDE at its command-line position: the regular
/// object `native.o` already defines `p1` there, so the PROVIDE is not
/// taken and the program prints `p1 native`. bald takes the PROVIDE and
/// binds `p1` to `t2` (`t2 default`): a strong definition from an ordinary
/// object is silently replaced. It needs an IR file before the native
/// definer and an IR file right after the script: without `ir2.o`, or with
/// `native.o` before `ir1.o`, bald agrees. That points at the LTO position
/// remapping: the script's position is anchored to the following input
/// `ir2.o`, which LTO replaces, and is remapped to the start of the
/// generated LTO objects - the position of the first IR file `ir1.o` -
/// which moves the PROVIDE ahead of `native.o`.
/// Likely: crates/bald-elf-prepare/src/positions.rs (`remap`: a position
/// whose input was an IR file becomes `generated.0`, the first IR file's
/// slot, instead of staying after the native inputs that preceded it).
#[test]
fn gnu_lto_provide_after_a_native_definition_stays_inactive_when_an_ir_file_follows() {
    let Some(case) = Case::new() else {
        return;
    };
    if !case.lto() {
        return;
    }
    case.write("main.c", "extern void p1(void);\nint main(void) { p1(); return 0; }\n");
    case.write("ir1.c", "#include <stdio.h>\nvoid t2(void) { puts(\"t2 default\"); }\n");
    case.write("native.c", "#include <stdio.h>\nvoid p1(void) { puts(\"p1 native\"); }\n");
    case.write("ir2.c", "int ir2_unused(void) { return 2; }\n");
    case.gcc(&["-O1", "-c", "main.c", "native.c"]);
    case.gcc(&["-O1", "-flto", "-c", "ir1.c", "ir2.c"]);
    case.write("defaults.ld", "PROVIDE(p1 = t2);\n");
    let args = ["-flto", "main.o", "ir1.o", "native.o", "defaults.ld", "ir2.o"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("p1 native\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("p1 native\n"),
        "native.o defines p1 before the script, so the PROVIDE is not taken"
    );
}

/// Severity: runtime. Input: compiler-generated (a `gcc -flto` object
/// whose unused helper calls a hook that an implicit script defaults with
/// `PROVIDE(p1 = t3);`, followed by a native archive that also implements
/// the hook beside a constructor: `gcc -flto main.o a01.o defaults.ld
/// libextra.a`; re-running the round-25 native PROVIDE fuzzer, seed 250517
/// (aarch64, `PROVIDE_HIDDEN`; the member's own undefined reference made
/// bald refuse the link "undefined symbol: p0 >>> referenced by
/// liba1.a(a11.o)"), reduced; clang `-flto` (LLVMgold) behaves the same).
///
/// GNU ld evaluates the PROVIDE at its position against the claimed IR
/// symbols: `a01.o`'s IR references `p1`, which is undefined there, and
/// `t3` is defined, so the script defines `p1` and `libextra.a(extra.o)` is
/// never extracted, neither before nor in the post-plugin rescan (where
/// `p1` is already defined). That the LTO output no longer calls `p1`
/// (`helper_p1` is dropped as unused) does not matter. GNU ld 2.44 prints
/// `main` and `t3@a01`. bald extracts `extra.o`: its constructor runs
/// (`ctor extra`), although `p1` still gets the PROVIDE's value. With a
/// native `a01.o`, or when the program calls the IR helper, bald agrees.
/// Likely: crates/bald-elf-provide-facts/src/positional.rs /
/// crates/bald-resolve-extract-demand (positional PROVIDE facts are taken
/// from the post-LTO references, where `p1` is no longer referenced, while
/// the claimed IR reference still seeds archive extraction after the
/// script).
#[test]
fn gnu_provide_taken_for_an_ir_reference_keeps_a_later_archive_member_out() {
    let Some(case) = Case::new() else {
        return;
    };
    if !case.lto() || !have(&["ar"]) {
        return;
    }
    case.write(
        "main.c",
        "#include <stdio.h>\nextern void t3(void);\nint main(void) { puts(\"main\"); t3(); return 0; }\n",
    );
    case.write(
        "a01.c",
        "#include <stdio.h>\nvoid t3(void) { puts(\"t3@a01\"); }\nextern void p1(void);\nvoid helper_p1(void) { p1(); }\n",
    );
    case.write(
        "extra.c",
        "#include <stdio.h>\nvoid p1(void) { puts(\"p1 extra\"); }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor extra\"); }\n",
    );
    case.gcc(&["-O1", "-c", "main.c", "extra.c"]);
    case.gcc(&["-O1", "-flto", "-c", "a01.c"]);
    ok(Command::new("ar").args(["rcs", "libextra.a", "extra.o"]).current_dir(&case.dir), "ar");
    case.write("defaults.ld", "PROVIDE(p1 = t3);\n");
    let args = ["-flto", "main.o", "a01.o", "defaults.ld", "libextra.a"];
    assert_eq!(case.run("ref", &args).as_deref(), Ok("main\nt3@a01\n"), "GNU ld 2.44");
    assert_eq!(
        case.run("bald", &args).as_deref(),
        Ok("main\nt3@a01\n"),
        "the PROVIDE defines p1 at its position for the IR reference, so extra.o stays out"
    );
}

/// Severity: runtime. Input: compiler-generated (a program that pins its
/// call with `__asm__(".symver f3,f3@L2_1")` to the version a shared
/// library currently exports as default (`f3@@L2_1`), linked with a script
/// default `PROVIDE(f3 = mine);`; round-25 native fuzzer seed 2072, which
/// matched GNU ld 2.44 in round 25 and now diverges, reduced; `PROVIDE_HIDDEN`, an `INSERT` script, a script
/// ahead of the objects and glibc's default `memcpy@GLIBC_2.14` with
/// `PROVIDE(memcpy = fast_copy);` behave the same on x86-64).
///
/// A reference pinned to a library's default version names the same
/// symbol as the unversioned name: GNU ld's ELF PROVIDE
/// takes over the shared library's default-version definition, and the
/// pinned reference binds to the script's definition. GNU ld 2.44 prints
/// `local mine` and imports no `f3`. (Only a pin to a non-default version,
/// `audit25_native::gnu_provide_is_not_activated_by_a_version_pinned_reference`,
/// stays with the library.) bald keeps the pinned reference as an import
/// of `f3@L2_1` and calls the library (`L2:f3`), while also defining a
/// local `f3` nothing uses.
/// Conditional activation must recognize demand for the provider's default
/// alias before final version folding; non-default pins stay independent.
#[test]
fn gnu_script_definition_answers_a_reference_pinned_to_the_default_version() {
    let Some(case) = Case::new() else { return };
    case.write("L2.map", "L2_1 { global: *; };\n");
    case.write("mine.c", "const char *mine(void) { return \"local mine\"; }\n");
    case.gcc(&["-O1", "-c", "mine.c"]);
    for default in [false, true] {
        case.write(
            "l2.c",
            if default {
                "const char *f3(void) { return \"L2:f3\"; }\n"
            } else {
                "const char *lib_f3(void) { return \"L2:f3\"; }\n__asm__(\".symver lib_f3,f3@L2_1\");\n"
            },
        );
        case.gcc(&[
            "-O1",
            "-fPIC",
            "-shared",
            "l2.c",
            "-o",
            "libL2.so",
            "-Wl,-soname,libL2.so",
            "-Wl,--version-script=L2.map",
        ]);
        for pinned in [false, true] {
            case.write(
                "main.c",
                &format!(
                    "#include <stdio.h>\nextern const char *f3(void);\n{}int main(void) {{ puts(f3()); return 0; }}\n",
                    if pinned { "__asm__(\".symver f3,f3@L2_1\");\n" } else { "" }
                ),
            );
            case.gcc(&["-O1", "-c", "main.c"]);
            for hidden in [false, true] {
                case.write(
                    "fallback.ld",
                    if hidden { "PROVIDE_HIDDEN(f3 = mine);\n" } else { "PROVIDE(f3 = mine);\n" },
                );
                for script_first in [false, true] {
                    let mut args = Vec::new();
                    if script_first {
                        args.push("fallback.ld");
                    }
                    args.extend(["main.o", "mine.o"]);
                    if !script_first {
                        args.push("fallback.ld");
                    }
                    args.extend(["-L.", "-lL2", "-Wl,-rpath,$ORIGIN"]);
                    let context =
                        format!("default={default} pinned={pinned} hidden={hidden} script_first={script_first}");
                    let expected = if pinned && !default { "L2:f3\n" } else { "local mine\n" };
                    let reference = case.run("ref", &args);
                    assert_eq!(reference.as_deref(), Ok(expected), "GNU reference: {context}");
                    assert_eq!(case.run("bald", &args), reference, "default-version conditional demand: {context}");
                    let output = ok(
                        Command::new("readelf").args(["--dyn-syms", "-W", "bald.out"]).current_dir(&case.dir),
                        "readelf",
                    );
                    let imported = String::from_utf8_lossy(&output.stdout).lines().any(|line| {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        fields.get(6) == Some(&"UND") && fields.get(7).is_some_and(|name| name.starts_with("f3@"))
                    });
                    assert_eq!(imported, pinned && !default, "pinned import: {context}");
                }
            }
        }
    }
}

/// A static script can contain native versioned definitions without any
/// shared provider. Ordinary demanded defaults still activate; unrelated
/// unused defaults must not introduce undefined expression operands.
#[cfg(target_arch = "x86_64")]
#[test]
fn gnu_static_defaults_with_versioned_objects_need_no_shared_provider() {
    let Some(case) = Case::new() else { return };
    case.write(
        "start.s",
        ".text\n.globl _start\n_start: movabs $used_default,%rdi\nsub $17,%edi\nmov $60,%eax\nsyscall\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    case.write(
        "versioned.s",
        ".text\n.globl versioned\nversioned: ret\n.symver versioned,versioned@V1\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    case.write("defaults.ld", "PROVIDE(used_default = 17);\nPROVIDE(unused_default = missing_operand);\n");
    case.gcc(&["-c", "start.s", "versioned.s"]);
    let input = ok(Command::new("readelf").args(["-sW", "versioned.o"]).current_dir(&case.dir), "versioned input");
    assert!(String::from_utf8_lossy(&input.stdout).contains("versioned@V1"));
    let args = ["-nostdlib", "-static", "-no-pie", "start.o", "versioned.o", "defaults.ld"];
    for linker in ["ref", "bald"] {
        assert_eq!(case.run(linker, &args).as_deref(), Ok(""));
        let image = format!("{linker}.out");
        let symbols =
            ok(Command::new("readelf").args(["-sW", &image]).current_dir(&case.dir), "static default symbols");
        let symbols = String::from_utf8_lossy(&symbols.stdout);
        assert!(
            symbols.lines().any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.get(6) == Some(&"ABS")
                    && fields.get(7) == Some(&"used_default")
                    && u64::from_str_radix(fields[1], 16) == Ok(17)
            }),
            "{symbols}"
        );
        assert!(!symbols.contains("unused_default") && !symbols.contains("missing_operand"), "{symbols}");
        assert!(
            symbols.lines().any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.len() >= 8 && fields[6] != "UND" && fields[7].split('@').next() == Some("versioned")
            }),
            "versioned input was not retained: {symbols}"
        );
        let headers =
            ok(Command::new("readelf").args(["-lW", &image]).current_dir(&case.dir), "static default headers");
        assert!(!String::from_utf8_lossy(&headers.stdout).contains("INTERP"));
        let dynamic =
            ok(Command::new("readelf").args(["-dW", &image]).current_dir(&case.dir), "static default dependencies");
        assert!(!String::from_utf8_lossy(&dynamic.stdout).contains("NEEDED"));
    }
}
