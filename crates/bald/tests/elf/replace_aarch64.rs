#![cfg(not(windows))]

//! ELF end-to-end tests: the re-placing patch on AArch64,
//! cross-compiled with GCC and run under
//! qemu-user, which enforces branch target identification.

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf_stdout};
use bald_test_support_elf::elf_harness::assert_success;
use bald_test_support_incremental::loader_view::assert_loads_like;
use std::path::{Path, PathBuf};
use std::process::Command;

const GCC: &str = "aarch64-linux-gnu-gcc";
const GXX: &str = "aarch64-linux-gnu-g++";
const QEMU: &str = "qemu-aarch64-static";
const SYSROOT: &str = "/usr/aarch64-linux-gnu";

fn cross() -> bool {
    let found = available(GCC) && available(QEMU) && Path::new(SYSROOT).join("lib/libc.so.6").exists();
    if !found {
        eprintln!("skipping: needs {GCC}, its glibc and {QEMU}");
    }
    found
}

fn compile(t: &TestDir, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let file = t.path(name);
    std::fs::write(&file, source).unwrap();
    let object = file.with_extension("o");
    let out = Command::new(GCC).arg("-c").args(flags).arg(&file).arg("-o").arg(&object).output().unwrap();
    assert_success(&out);
    object
}

/// Link `inputs` into `image` through the GCC driver (the C++ one for a
/// directory with `main.cc`), with bald as `ld` or as `ld.lld`; cached
/// unless the image is `fresh`. Returns stderr.
fn link(t: &TestDir, lld: bool, image: &str, flags: &[&str], inputs: &[PathBuf]) -> String {
    let tools = bald_as_ld(t);
    let mut command = Command::new(if t.path("main.cc").exists() { GXX } else { GCC });
    command.arg(format!("-B{}/", tools.display()));
    if lld {
        let _ = std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_bald"), tools.join("ld.lld"));
        command.arg("-fuse-ld=lld");
    }
    command.args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]).args(flags);
    command.arg("-o").arg(t.path(image)).args(inputs);
    command.env("BALD_CACHE", if image == "fresh" { "0".into() } else { t.path("cache") });
    let out = command.output().unwrap();
    assert_success(&out);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn run(t: &TestDir, image: &str) -> (Option<i32>, String) {
    let mut command = Command::new(QEMU);
    command.args(["-L", SYSROOT, "-E"]).arg(format!("LD_LIBRARY_PATH={}", t.dir.path().display()));
    let out = command.arg(t.path(image)).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn replaced(log: &str) -> bool {
    log.contains("replace-link")
}

const LIBRARY: &str = "__thread int lib_tls = 40;\nint lib_var = 9;\n\
    int lib_fn(int x) { return x + lib_var + lib_tls; }\nint lib_other(int x) { return x * 5; }\n";

const MAIN: &str = "#include <stdio.h>\n__thread int tl_b = 7;\nint g_b = 11;\nextern int g_a;\n\
    typedef int (*fn)(int);\nfn get_fa(void);\nint fa(int), sw(int);\n\
    int fb(int x) { return x + g_a + tl_b; }\n\
    int main(int argc, char **argv) {\n    (void)argv;\n    fn f = get_fa();\n\
    printf(\"%d %d %d %d\\n\", fa(argc), f(2), f == fa, sw(argc + 2));\n    return 0;\n}\n";

/// The edited unit: `first` as the full link has it, and then with calls
/// to new imports (one bound on its first call), a new weak reference, a
/// library's variable and thread-local, a new function, a larger jump
/// table, and thread-local data of another shape.
fn unit(first: bool) -> String {
    let (more, grown, cases, data) = if first {
        ("", "", "", "")
    } else {
        (
            " + (int)strtol(\"12\", 0, 10) + tl_b + lib_tls + lib_other(x) + lib_var + (int)tl_new",
            "x += extra(x); puts(\"edited\"); if (wk2) x += wk2(x); tl_new += x;",
            "case 7: return 77; case 8: return 85; case 9: return 93;",
            "__thread long tl_new __attribute__((aligned(32))) = 1000;\n\
             int extra(int y) { return y * 77 + tl_a; }\n",
        )
    };
    format!(
        "#include <stdio.h>\n#include <stdlib.h>\n__thread int tl_a = 5;\nstatic __thread int tl_s;\n\
         extern __thread int tl_b;\nextern __thread int lib_tls;\nextern int g_b, lib_var;\nint g_a = 3;\n\
         int fa(int x);\nint fb(int x);\nint lib_fn(int);\nint lib_other(int);\n\
         __attribute__((weak)) int wk(int);\n__attribute__((weak)) int wk2(int);\n{data}\
         __attribute__((noinline)) static int loc(int x) {{ return x * 3 + g_b{more}; }}\n\
         typedef int (*fn)(int);\nfn fp = fb;\nfn get_fa(void) {{ return fa; }}\n\
         int fa(int x) {{ tl_s += x; {grown} tl_a += tl_b; if (wk) x += wk(1);\n\
         return loc(x) + fb(x) + tl_a + tl_s + lib_fn(x); }}\n\
         int sw(int v) {{ switch (v) {{ case 1: return 11; case 2: return 27; case 3: return 31;\n\
         case 4: return 47; case 5: return 59; case 6: return 61; {cases} default: return 0; }} }}\n"
    )
}

#[test]
fn an_aarch64_pie_is_re_placed_as_a_full_link_lays_it_out() {
    if !cross() {
        return;
    }
    for (lld, pic) in [(false, "-fPIE"), (true, "-fPIE"), (false, "-fPIC")] {
        let t = TestDir::new();
        let flags = [pic, "-O2", "-g", "-ffunction-sections"];
        let library = compile(&t, "lib.c", LIBRARY, &["-fPIC", "-O2"]);
        let mut shared = Command::new(GCC);
        shared.args(["-shared", "-Wl,-soname,libt.so", "-o"]).arg(t.path("libt.so")).arg(library);
        assert_success(&shared.output().unwrap());
        let inputs = [compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), t.path("libt.so")];
        // A descriptor's access to a library's thread-local is a full link's.
        let source = |first: bool| if pic == "-fPIC" { unit(first).replace(" + lib_tls", "") } else { unit(first) };
        compile(&t, "unit.c", &source(true), &flags);
        assert!(!replaced(&link(&t, lld, "out", &["-pie"], &inputs)));
        assert_eq!(run(&t, "out"), (Some(0), "88 102 1 31\n".to_owned()));
        compile(&t, "unit.c", &source(false), &flags);
        let log = link(&t, lld, "out", &["-pie"], &inputs);
        assert!(replaced(&log), "{log}");
        link(&t, lld, "fresh", &["-pie"], &inputs);
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        let ran = run(&t, "out");
        assert_eq!(ran.0, Some(0), "{log}");
        assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}");
        assert_eq!(ran, run(&t, "fresh"));
        // The patched image is patched again.
        compile(&t, "unit.c", &source(false).replace("return 93;", "return 94;"), &flags);
        let log = link(&t, lld, "out", &["-pie"], &inputs);
        assert!(replaced(&log), "{log}");
        link(&t, lld, "fresh", &["-pie"], &inputs);
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(run(&t, "out"), run(&t, "fresh"));
    }
}

/// `_start` with a note that marks the object for branch target
/// identification, as the compiler marks the others.
const START: &str = "\t.text\n\t.globl _start\n\t.type _start, %function\n_start:\n\tbti c\n\tbl main\n\
    \tmov x8, #93\n\tsvc #0\n\t.size _start, .-_start\n\t.section .note.gnu.property,\"a\"\n\t.p2align 3\n\
    \t.long 4\n\t.long 16\n\t.long 5\n\t.asciz \"GNU\"\n\t.long 0xc0000000\n\t.long 4\n\t.long 1\n\t.long 0\n";

fn symbol(image: &Path, name: &str) -> u64 {
    let table = readelf_stdout(&["-s", "-W"], image);
    let line = table.lines().find(|line| line.split_whitespace().nth(7) == Some(name)).expect("no such symbol");
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

#[test]
fn a_moved_aarch64_function_leaves_a_landing_pad_and_a_branch() {
    if !cross() {
        return;
    }
    for protection in ["-mbranch-protection=bti", "-mbranch-protection=none"] {
        let t = TestDir::new();
        let flags = [protection, "-O2", "-ffreestanding", "-fno-pic", "-ffunction-sections"];
        // Another object holds the function's address, and calls through it.
        let main = "typedef int (*fn)(int);\nint f(int), g(int);\nvolatile fn fp = f;\nvolatile fn gp = g;\n\
            int main(void) { return fp(4) + gp(5) + (fp == f); }\n";
        let small = "int ga = 3;\nint f(int x) { return x + ga; }\nint g(int x) { return x * 2; }\n";
        let large = "int ga = 3;\nint gb = 100;\nint f(int x) { if (x > 100) return x * ga + gb;\n\
            if (x < -5) return x - gb * ga; return x + ga + gb / 50 + (x & 1) * gb; }\n\
            int g(int x) { return x * 2; }\n";
        let inputs = [compile(&t, "start.S", START, &flags), t.path("unit.o"), compile(&t, "main.c", main, &flags)];
        let link_flags = ["-nostdlib", "-static", "-Wl,--eh-frame-hdr"];
        compile(&t, "unit.c", small, &flags);
        assert!(!replaced(&link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(run(&t, "out").0, Some(18));
        let guarded = readelf_stdout(&["-n"], &t.path("out")).contains("BTI");
        assert_eq!(guarded, protection.ends_with("bti"));
        let was = symbol(&t.path("out"), "f");
        compile(&t, "unit.c", large, &flags);
        let log = link(&t, false, "out", &link_flags, &inputs);
        assert!(replaced(&log), "{log}");
        link(&t, false, "fresh", &link_flags, &inputs);
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        // The pointer the other object holds is the function's still, and
        // an indirect call through it lands where it may.
        assert_eq!(run(&t, "out").0, Some(20), "{log}");
        assert_eq!(run(&t, "out"), run(&t, "fresh"));
        let body = symbol(&t.path("out"), "f");
        assert_ne!(body, was);
        let jump = read_at_va(&t.path("out"), was, 8);
        let words: Vec<u32> = jump.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
        let branch = |from: u64| 0x1400_0000 | (((body - from) >> 2) as u32 & 0x03ff_ffff);
        if guarded {
            // bti c; b body
            assert_eq!(words, [0xd503_245f, branch(was + 4)]);
        } else {
            assert_eq!(words[0], branch(was));
        }
    }
}

/// Exceptions unwind through re-placed code: its new frame descriptions,
/// landing pads and tables, which a static image's start-up code also
/// registers by the address of the section the patch moves.
#[test]
fn exceptions_unwind_through_re_placed_aarch64_code() {
    if !cross() || !available(GXX) {
        return;
    }
    let main = "#include <cstdio>\nint middle(int, int *);\nint depth(int x) { return x * 2; }\n\
        int main(int argc, char **) {\n    int count = 0, sum = 0;\n    for (int i = 0; i < 6; i++) {\n\
        try { sum += middle(i + argc - 1, &count); }\n\
        catch (int e) { std::printf(\"caught %d\\n\", e); sum += 100; }\n\
        catch (long e) { std::printf(\"long %ld\\n\", e); sum += 1000; }\n    }\n\
        std::printf(\"%d %d\\n\", sum, count);\n    return 0;\n}\n";
    let head = "int depth(int x);\nstruct Guard { int *p; ~Guard() { ++*p; } };\n";
    let first = "int thrower(int x) { if (x > 2) throw x; return x; }\n\
        int middle(int x, int *count) { Guard g{count}; return thrower(x) + depth(x); }\n";
    // A new function that throws, and a handler that throws again.
    let edited = "static int inner(int x) { if (x == 4) throw 44L; return x * 3; }\n\
        int thrower(int x) { if (x > 4) throw x * 3; return x + inner(x); }\n\
        int middle(int x, int *count) {\n    Guard g{count};\n\
        try { return thrower(x) + depth(x); } catch (long e) { ++*count; throw e + 1; }\n}\n";
    for (pic, shape) in [("-fno-pic", "-static"), ("-fPIE", "-static-pie"), ("-fPIE", "-pie")] {
        let t = TestDir::new();
        let flags = [pic, "-O2", "-g", "-ffunction-sections"];
        let inputs = [compile(&t, "main.cc", main, &flags), t.path("unit.o")];
        let link_flags = [shape, "-Wl,--eh-frame-hdr"];
        compile(&t, "unit.cc", &format!("{head}{first}"), &flags);
        assert!(!replaced(&link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(run(&t, "out"), (Some(0), "caught 3\ncaught 4\ncaught 5\n309 6\n".to_owned()));
        compile(&t, "unit.cc", &format!("{head}{edited}"), &flags);
        let log = link(&t, false, "out", &link_flags, &inputs);
        assert!(replaced(&log), "{shape}: {log}");
        link(&t, false, "fresh", &link_flags, &inputs);
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(run(&t, "out"), (Some(0), "long 45\ncaught 15\n1136 7\n".to_owned()), "{shape}");
        assert_eq!(run(&t, "out"), run(&t, "fresh"));
    }
}

/// A shared library's code reaches a thread-local through what the loader
/// fills: a descriptor's two words, or a slot
/// that holds its offset from the thread pointer. An edit that reads the ones the link made
/// slots for is re-placed; one that needs another, or leaves one unread,
/// links in full.
#[test]
fn an_aarch64_shared_library_code_reads_thread_locals_through_the_slots_its_link_made() {
    if !cross() {
        return;
    }
    let pic = ["-O0", "-fPIC", "-ffunction-sections", "-fdata-sections"];
    let optimized = [&pic[..], &["-O2"]].concat();
    let t = TestDir::new();
    let main = compile(
        &t,
        "main.c",
        "#include <stdio.h>\n#include <dlfcn.h>\n\
         int main(void) {\n\
           void *library = dlopen(\"libuse.so\", RTLD_NOW);\n\
           if (!library) return 1;\n\
           int (*first)(int) = dlsym(library, \"first\");\n\
           int (*second)(int) = dlsym(library, \"second\");\n\
           int (*third)(int) = dlsym(library, \"third\");\n\
           if (!first || !second || !third) return 2;\n\
           int a = first(1), b = second(2), c = first(3), d = third(4);\n\
           if (dlclose(library)) return 3;\n\
           printf(\"%d %d %d %d\\n\", a, b, c, d); return 0;\n}\n",
        &["-O0"],
    );
    let mut program = Command::new(GCC);
    program.arg("-o").arg(t.path("program")).arg(&main).arg("-ldl");
    assert_success(&program.output().unwrap());
    let hidden = "__attribute__((visibility(\"hidden\")))";
    // The object that has the thread-locals: its data stays where it is
    // while it is of the same shape; of another, every thread's block is
    // laid out again, and the loader told where each variable is. (It reads
    // the one another object reads by its offset as that object does: a GNU
    // link makes every access to such a variable one by its offset, which
    // no patch does.)
    let value = |counter: i32, add: i32, more: &str| {
        format!(
            "{more}__thread int counter = {counter};\n__thread int spare = 9000;\n{hidden} __thread int quiet = 70;\n\
             __thread int early __attribute__((tls_model(\"initial-exec\"))) = 3000;\n\
             int own(void) {{ return counter + quiet + early + spare + {add}; }}\n"
        )
    };
    let first = |add: i32, reads: &str| {
        format!(
            "extern __thread int counter, spare;\nextern {hidden} __thread int quiet;\n\
             int first(int x) {{ return x + {add} + {reads}; }}\n"
        )
    };
    let second = |add: i32| {
        format!(
            "extern __thread int early __attribute__((tls_model(\"initial-exec\")));\n\
             int second(int x) {{ return x + {add} + early; }}\n"
        )
    };
    // The hidden one is the library's own: told to the loader by where it
    // is in the library's block, not by a name.
    let third =
        |add: i32| format!("extern {hidden} __thread int quiet;\nint third(int x) {{ return x + {add} + quiet; }}\n");
    for lld in [false, true] {
        let inputs = [
            compile(&t, "value.c", &value(500, 0, ""), &pic),
            compile(&t, "first.c", &first(10, "counter++ + quiet"), &pic),
            compile(&t, "second.c", &second(20), &pic),
            compile(&t, "third.c", &third(5), &optimized),
        ];
        let _ = std::fs::remove_file(t.path("cache"));
        assert!(!replaced(&link(&t, lld, "libuse.so", &["-shared"], &inputs)));
        assert_eq!(run(&t, "program").1, "581 3022 584 79\n");
        let extra = "static __thread int extra = 4;\nint reads_extra(void) { return extra++; }\n\
                     static __thread int direct __attribute__((tls_model(\"initial-exec\"))) = 1;\n\
                     int reads_direct(void) { return direct; }\n";
        let edits = [
            // The same accesses, twice over, and the other objects'.
            ("first.c", first(100, "counter++ + quiet"), true, "671 3022 674 79\n"),
            ("second.c", second(200), true, "671 3202 674 79\n"),
            ("third.c", third(50), true, "671 3202 674 124\n"),
            ("first.c", first(1000, "quiet + counter++"), true, "1571 3202 1574 124\n"),
            // One more thread-local, read through the pair another object's
            // access had the link make.
            ("first.c", first(10, "counter++ + quiet + spare"), true, "9581 3202 9584 124\n"),
            ("first.c", first(20, "counter++ + quiet + spare"), true, "9591 3202 9594 124\n"),
            // And one fewer.
            ("first.c", first(30, "counter++ + spare"), false, "9531 3202 9534 124\n"),
            // The code of the object that has them, and what one starts as.
            ("value.c", value(500, 7, ""), true, "9531 3202 9534 124\n"),
            ("value.c", value(600, 7, ""), true, "9631 3202 9634 124\n"),
            // Another thread-local, before the others, moves each of them in
            // every thread's block; so does one that grows, and one that goes.
            ("value.c", value(600, 7, "__thread int more = 4;\n"), true, "9631 3202 9634 124\n"),
            ("value.c", value(600, 8, "__thread long more[3] = {4};\n"), true, "9631 3202 9634 124\n"),
            ("value.c", value(700, 8, "__thread long more[3] = {4};\n"), true, "9731 3202 9734 124\n"),
            ("value.c", value(700, 9, ""), true, "9731 3202 9734 124\n"),
            // Thread-locals only the object names, read through slots the link
            // made none for: the patch makes them, and drops them with their readers.
            ("value.c", value(700, 9, extra), true, "9731 3202 9734 124\n"),
            ("value.c", value(700, 10, extra), true, "9731 3202 9734 124\n"),
            ("value.c", value(700, 11, ""), true, "9731 3202 9734 124\n"),
        ];
        for (file, source, patched, says) in edits {
            compile(&t, file, &source, if file == "third.c" { &optimized } else { &pic });
            let log = link(&t, lld, "libuse.so", &["-shared"], &inputs);
            // (An edit that moves nothing is patched where it is.)
            assert_eq!(replaced(&log) || log.contains("patch-link"), patched, "lld {lld}, {says}: {log}");
            assert_eq!(run(&t, "program").1, says, "lld {lld}: {log}");
            link(&t, lld, "fresh", &["-shared"], &inputs);
            assert_loads_like(&t.path("libuse.so"), &t.path("fresh"));
        }
    }
}
