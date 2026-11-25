#![cfg(not(windows))]

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf_stdout};
use bald_test_support_elf::elf_harness::assert_success;
use bald_test_support_incremental::loader_view::assert_loads_like;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A GNU cross toolchain, its glibc and the qemu that runs its programs.
struct Target {
    gcc: &'static str,
    gxx: &'static str,
    qemu: &'static str,
    sysroot: &'static str,
}

const A64: Target = Target {
    gcc: "aarch64-linux-gnu-gcc",
    gxx: "aarch64-linux-gnu-g++",
    qemu: "qemu-aarch64-static",
    sysroot: "/usr/aarch64-linux-gnu",
};

const RV: Target = Target {
    gcc: "riscv64-linux-gnu-gcc",
    gxx: "riscv64-linux-gnu-g++",
    qemu: "qemu-riscv64-static",
    sysroot: "/usr/riscv64-linux-gnu",
};

impl Target {
    fn cross(&self) -> bool {
        let found =
            available(self.gcc) && available(self.qemu) && Path::new(self.sysroot).join("lib/libc.so.6").exists();
        if !found {
            eprintln!("skipping: needs {}, its glibc and {}", self.gcc, self.qemu);
        }
        found
    }

    fn compile(&self, t: &TestDir, name: &str, source: &str, flags: &[&str]) -> PathBuf {
        let file = t.path(name);
        std::fs::write(&file, source).unwrap();
        let object = file.with_extension("o");
        let out = Command::new(self.gcc).arg("-c").args(flags).arg(&file).arg("-o").arg(&object).output().unwrap();
        assert_success(&out);
        object
    }

    /// Link `inputs` into `image` through the GCC driver (the C++ one for a
    /// directory with `main.cc`), with bald as `ld` or as `ld.lld`; cached
    /// unless the image is `fresh`. Returns stderr.
    fn link(&self, t: &TestDir, lld: bool, image: &str, flags: &[&str], inputs: &[PathBuf]) -> String {
        let tools = bald_as_ld(t);
        let mut command = Command::new(if t.path("main.cc").exists() { self.gxx } else { self.gcc });
        command.arg(format!("-B{}/", tools.display()));
        if lld {
            bald_as(&tools, "ld.lld");
            command.arg("-fuse-ld=lld");
        }
        command.args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]).args(flags);
        command.arg("-o").arg(t.path(image)).args(inputs);
        command.env("BALD_CACHE", if image == "fresh" { "0".into() } else { t.path("cache") });
        let out = command.output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn run(&self, t: &TestDir, image: &str) -> (Option<i32>, String) {
        let mut command = Command::new(self.qemu);
        command.args(["-L", self.sysroot, "-E"]).arg(format!("LD_LIBRARY_PATH={}", t.dir.path().display()));
        let out = command.arg(t.path(image)).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Relink `image` after an edit: the patch is made, the image looks to the
    /// loader as a full link of the same inputs does, and runs as it does.
    #[track_caller]
    fn relink(&self, t: &TestDir, lld: bool, flags: &[&str], inputs: &[PathBuf]) -> (Option<i32>, String) {
        let log = self.link(t, lld, "out", flags, inputs);
        assert!(replaced(&log), "{flags:?}: {log}");
        self.link(t, lld, "fresh", flags, inputs);
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        let ran = self.run(t, "out");
        assert_eq!(ran, self.run(t, "fresh"), "{flags:?}: {log}");
        ran
    }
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

/// A link's relaxation shortens code by what its own layout decides, and
/// with it the size of each function the image exports: of `main`, and of
/// every function another object loads the address of, in a GNU link. So
/// a riscv64 image is re-placed where the link relaxes nothing, where the
/// objects leave it nothing to relax, or where it exports no function.
#[test]
fn a_pie_is_re_placed_as_a_full_link_lays_it_out() {
    type Case = (bool, &'static [&'static str], &'static [&'static str]);
    let a64: &[Case] = &[
        (false, &["-fPIE", "-ffunction-sections"], &["-pie"]),
        (true, &["-fPIE", "-ffunction-sections"], &["-pie"]),
        (false, &["-fPIC", "-ffunction-sections"], &["-pie"]),
    ];
    let rv: &[Case] = &[
        (false, &["-fPIE"], &["-pie", "-Wl,--no-relax"]),
        (false, &["-fPIE", "-mno-relax"], &["-pie"]),
        (true, &["-fPIE"], &["-pie"]),
        (true, &["-fPIE", "-ffunction-sections", "-falign-functions=16"], &["-pie", "-Wl,--gc-sections"]),
    ];
    for (target, cases) in [(&A64, a64), (&RV, rv)] {
        if !target.cross() {
            continue;
        }
        for &(lld, compiled, linked) in cases {
            let t = TestDir::new();
            let flags = [compiled, &["-O2", "-g"]].concat();
            let library = target.compile(&t, "lib.c", LIBRARY, &["-fPIC", "-O2"]);
            let mut shared = Command::new(target.gcc);
            shared.args(["-shared", "-Wl,-soname,libt.so", "-o"]).arg(t.path("libt.so")).arg(library);
            assert_success(&shared.output().unwrap());
            let inputs = [target.compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), t.path("libt.so")];
            // A descriptor's access to a library's thread-local is a full link's.
            let pic = compiled.contains(&"-fPIC");
            let source = |first: bool| if pic { unit(first).replace(" + lib_tls", "") } else { unit(first) };
            target.compile(&t, "unit.c", &source(true), &flags);
            assert!(!replaced(&target.link(&t, lld, "out", linked, &inputs)));
            assert_eq!(target.run(&t, "out"), (Some(0), "88 102 1 31\n".to_owned()));
            target.compile(&t, "unit.c", &source(false), &flags);
            let ran = target.relink(&t, lld, linked, &inputs);
            assert_eq!(ran.0, Some(0));
            assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}");
            // The patched image is patched again.
            target.compile(&t, "unit.c", &source(false).replace("return 93;", "return 94;"), &flags);
            target.relink(&t, lld, linked, &inputs);
        }
    }
}

/// A static executable exports nothing, so the image is re-placed though
/// its link relaxes: with code that asks for alignments, whose padding a
/// link trims, and with code that leaves a link nothing to relax.
#[test]
fn a_static_riscv64_executable_is_re_placed_though_its_link_relaxes() {
    if !RV.cross() {
        return;
    }
    let cases: [&[&str]; 3] = [
        &["-fno-pic"],
        &["-fno-pic", "-ffunction-sections", "-falign-functions=16", "-falign-loops=8"],
        &["-fPIE", "-mno-relax"],
    ];
    for compiled in cases {
        let t = TestDir::new();
        let flags = [compiled, &["-O2", "-g"]].concat();
        let inputs =
            [RV.compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), RV.compile(&t, "lib.c", LIBRARY, &flags)];
        RV.compile(&t, "unit.c", &unit(true), &flags);
        assert!(!replaced(&RV.link(&t, false, "out", &["-static", "-Wl,--eh-frame-hdr"], &inputs)));
        assert_eq!(RV.run(&t, "out"), (Some(0), "88 102 1 31\n".to_owned()));
        // A static program's library reads thread-local data in more
        // objects than a template is laid out afresh for: the edit leaves
        // the template as it is.
        let edited = unit(false)
            .replace("__thread long tl_new __attribute__((aligned(32))) = 1000;\n", "")
            .replace(" + (int)tl_new", "")
            .replace(" tl_new += x;", "");
        RV.compile(&t, "unit.c", &edited, &flags);
        let ran = RV.relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs);
        assert_eq!(ran.0, Some(0), "{compiled:?}");
        assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}");
        RV.compile(&t, "unit.c", &edited.replace("return 93;", "return 94;"), &flags);
        RV.relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs);
    }
}

/// The unit of a shared library, and then with a function grown, a new
/// export and a call to a new import.
fn library_unit(first: bool) -> String {
    let (more, grown, cases, data) = if first {
        ("", "", "", "")
    } else {
        (
            " + (int)strtol(\"12\", 0, 10)",
            "x += extra(x); puts(\"edited\");",
            "case 7: return 77; case 8: return 85; case 9: return 93;",
            "int extra(int y) { return y * 77 + g_a; }\n",
        )
    };
    format!(
        "#include <stdio.h>\n#include <stdlib.h>\nextern int g_b;\nint g_a = 3;\nint fa(int x);\nint fb(int x);\n{data}\
         __attribute__((noinline)) static int loc(int x) {{ return x * 3 + g_b + atoi(\"0\"){more}; }}\n\
         typedef int (*fn)(int);\nfn fp = fb;\nfn get_fa(void) {{ return fa; }}\n\
         int fa(int x) {{ {grown} return loc(x) + fb(x); }}\n\
         int sw(int v) {{ switch (v) {{ case 1: return 11; case 2: return 27; case 3: return 31;\n\
         case 4: return 47; case 5: return 59; case 6: return 61; {cases} default: return 0; }} }}\n"
    )
}

/// A shared library's exports are sized by their code, so it is re-placed
/// where its link relaxes nothing; the program that uses it runs as with
/// a full link's.
#[test]
fn a_riscv64_shared_library_is_re_placed_for_the_program_that_uses_it() {
    if !RV.cross() {
        return;
    }
    let main = "#include <stdio.h>\nint g_b = 11;\nextern int g_a;\ntypedef int (*fn)(int);\nfn get_fa(void);\n\
        int fa(int), sw(int);\nint fb(int x) { return x + g_a; }\n\
        int main(int argc, char **argv) {\n    (void)argv;\n    fn f = get_fa();\n\
        printf(\"%d %d %d %d\\n\", fa(argc), f(2), f == fa, sw(argc + 2));\n    return 0;\n}\n";
    for linked in [&["-Wl,--no-relax"][..], &["-Wl,--no-relax", "-Wl,--gc-sections", "-Wl,-z,now"]] {
        let t = TestDir::new();
        let flags = ["-fPIC", "-O2", "-g", "-ffunction-sections"];
        let linked = [&["-shared", "-Wl,-soname,libu.so"], linked].concat();
        let inputs = [t.path("unit.o")];
        RV.compile(&t, "unit.c", &library_unit(true), &flags);
        assert!(!replaced(&RV.link(&t, false, "libu.so", &linked, &inputs)));
        let program = RV.compile(&t, "main.c", main, &["-fPIE", "-O2"]);
        let mut driver = Command::new(RV.gcc);
        driver.arg(program).arg(t.path("libu.so")).arg("-o").arg(t.path("prog"));
        assert_success(&driver.output().unwrap());
        assert_eq!(RV.run(&t, "prog"), (Some(0), "18 22 1 31\n".to_owned()));
        for edit in ["return 93;", "return 94;"] {
            RV.compile(&t, "unit.c", &library_unit(false).replace("return 93;", edit), &flags);
            let log = RV.link(&t, false, "libu.so", &linked, &inputs);
            assert!(replaced(&log), "{linked:?}: {log}");
            RV.link(&t, false, "fresh", &linked, &inputs);
            assert_loads_like(&t.path("libu.so"), &t.path("fresh"));
            let ran = RV.run(&t, "prog");
            assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}: {log}");
            // The same program with the full link's library.
            std::fs::create_dir_all(t.path("full")).unwrap();
            std::fs::copy(t.path("fresh"), t.path("full/libu.so")).unwrap();
            let mut command = Command::new(RV.qemu);
            command.args(["-L", RV.sysroot, "-E"]).arg(format!("LD_LIBRARY_PATH={}", t.path("full").display()));
            let out = command.arg(t.path("prog")).output().unwrap();
            assert_eq!(ran, (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned()));
        }
    }
}

/// `_start` for a program without a C library: the global pointer a
/// relaxing link addresses data from, then `main`, then `exit`.
const START: &str = "\t.text\n\t.globl _start\n\t.type _start, @function\n_start:\n\t.option push\n\
    \t.option norelax\n\tla gp, __global_pointer$\n\t.option pop\n\tcall main\n\tli a7, 93\n\tecall\n\
    \t.size _start, .-_start\n";

fn symbol(image: &Path, name: &str) -> u64 {
    let table = readelf_stdout(&["-s", "-W"], image);
    let line = table.lines().find(|line| line.split_whitespace().nth(7) == Some(name)).expect("no such symbol");
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

/// A function that outgrows its place moves, and its old address, which
/// another object holds and calls through, jumps to it: by a `jal` where
/// that reaches, which changes no register, and farther through `t3`.
#[test]
fn a_moved_riscv64_function_leaves_a_jump_to_its_body() {
    if !RV.cross() {
        return;
    }
    for (arch, far) in [("-march=rv64gc", false), ("-march=rv64g", false), ("-march=rv64gc", true)] {
        let t = TestDir::new();
        let flags = [arch, "-mabi=lp64d", "-O2", "-ffreestanding", "-fno-pic", "-ffunction-sections"];
        // With four megabytes of data, the patch's code is out of a `jal`'s reach.
        let (big, read) = if far { ("char big[4 << 20];\n", " + big[77]") } else { ("", "") };
        let main = format!(
            "typedef int (*fn)(int);\nint f(int), g(int);\nvolatile fn fp = f;\nvolatile fn gq = g;\n{big}\
             int main(void) {{ return fp(4) + gq(5) + (fp == f){read}; }}\n"
        );
        let small = "int ga = 3;\nint f(int x) { return x + ga; }\nint g(int x) { return x * 2; }\n";
        let large = "int ga = 3;\nint gb = 100;\nint f(int x) { if (x > 100) return x * ga + gb;\n\
            if (x < -5) return x - gb * ga; return x + ga + gb / 50 + (x & 1) * gb; }\n\
            int g(int x) { return x * 2; }\n";
        let inputs =
            [RV.compile(&t, "start.S", START, &flags), t.path("unit.o"), RV.compile(&t, "main.c", &main, &flags)];
        let link_flags = ["-nostdlib", "-static", "-Wl,--eh-frame-hdr"];
        RV.compile(&t, "unit.c", small, &flags);
        assert!(!replaced(&RV.link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(RV.run(&t, "out").0, Some(18));
        let was = symbol(&t.path("out"), "f");
        RV.compile(&t, "unit.c", large, &flags);
        // The pointer the other object holds is the function's still.
        assert_eq!(RV.relink(&t, false, &link_flags, &inputs).0, Some(20), "{arch} {far}");
        let body = symbol(&t.path("out"), "f");
        assert_ne!(body, was);
        let jump = read_at_va(&t.path("out"), was, 8);
        let words: Vec<u32> = jump.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
        let distance = body.wrapping_sub(was) as i64;
        if far {
            // auipc t3, %pcrel_hi(body); jalr zero, %pcrel_lo(body)(t3)
            assert!(distance >= 1 << 20);
            let high = (distance + 0x800) >> 12;
            let low = (distance - (high << 12)) as u32 & 0xfff;
            assert_eq!(words, [0x0000_0e17 | (high as u32) << 12, 0x000e_0067 | low << 20]);
        } else {
            // jal zero, body
            let offset = distance as u32;
            let jal = 0x6f
                | ((offset >> 20) & 1) << 31
                | ((offset >> 1) & 0x3ff) << 21
                | ((offset >> 11) & 1) << 20
                | ((offset >> 12) & 0xff) << 12;
            assert_eq!(words, [jal, 0]);
        }
    }
}

/// Data that grows moves, and the unchanged object that reads it is laid
/// out again: its code as the compiler wrote it, which the image has
/// relaxed.
#[test]
fn riscv64_data_that_grows_moves_with_the_code_that_reads_it() {
    if !RV.cross() {
        return;
    }
    let main = "#include <stdio.h>\nextern int table[];\nextern int count;\nint sum(void);\n\
        long first[4] = {5, 6, 7, 8};\n\
        int main(void) {\n    int s = 0;\n    for (int i = 0; i < count; i++) s += table[i];\n\
        printf(\"%d %d\\n\", s, sum() + (int)first[1] - 6);\n    return 0;\n}\n";
    let first = "int table[4] = {1, 2, 3, 4};\nint count = 4;\nint sum(void) { return table[0] + table[3]; }\n";
    let edited = "int table[40] = {1, 2, 3, 4, [39] = 100};\nint count = 40;\n\
        int sum(void) { return table[0] + table[39]; }\n";
    let t = TestDir::new();
    let flags = ["-fno-pic", "-O2"];
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o")];
    RV.compile(&t, "unit.c", first, &flags);
    assert!(!replaced(&RV.link(&t, false, "out", &["-static", "-Wl,--eh-frame-hdr"], &inputs)));
    assert_eq!(RV.run(&t, "out"), (Some(0), "10 5\n".to_owned()));
    RV.compile(&t, "unit.c", edited, &flags);
    assert_eq!(RV.relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs), (Some(0), "110 101\n".to_owned()));
}

/// Exceptions unwind through re-placed code: its new frame descriptions
/// (whose ranges and advances RISC-V gives as pairs of labels), its landing
/// pads and its tables, which a static image's start-up code also
/// registers by the address of the section the patch moves.
#[test]
fn exceptions_unwind_through_re_placed_code() {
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
    let a64: &[(&str, &str)] = &[("-fno-pic", "-static"), ("-fPIE", "-static-pie"), ("-fPIE", "-pie")];
    let rv: &[(&str, &str)] = &[("-fno-pic", "-static"), ("-fPIE", "-pie")];
    for (target, shapes) in [(&A64, a64), (&RV, rv)] {
        if !target.cross() || !available(target.gxx) {
            continue;
        }
        for &(pic, shape) in shapes {
            let t = TestDir::new();
            let flags = [pic, "-O2", "-g", "-ffunction-sections"];
            let inputs = [target.compile(&t, "main.cc", main, &flags), t.path("unit.o")];
            let link_flags = [shape, "-Wl,--eh-frame-hdr"];
            target.compile(&t, "unit.cc", &format!("{head}{first}"), &flags);
            assert!(!replaced(&target.link(&t, false, "out", &link_flags, &inputs)));
            assert_eq!(target.run(&t, "out"), (Some(0), "caught 3\ncaught 4\ncaught 5\n309 6\n".to_owned()));
            target.compile(&t, "unit.cc", &format!("{head}{edited}"), &flags);
            let ran = target.relink(&t, false, &link_flags, &inputs);
            assert_eq!(ran, (Some(0), "long 45\ncaught 15\n1136 7\n".to_owned()), "{shape}");
        }
    }
}

/// Where a patch cannot leave what a full link would, the link runs in
/// full, and says why; what a GNU link exports for loads through the GOT
/// follows the loads.
#[test]
fn what_a_riscv64_patch_cannot_match_links_in_full() {
    if !RV.cross() {
        return;
    }
    // A GNU link exports `fa`, whose address another object loads. A
    // full link's relaxation would leave its code shorter than the patch
    // does: the size the image gives it is layout, and the patch is made.
    let t = TestDir::new();
    let flags = ["-fPIE", "-O2"];
    let library = RV.compile(&t, "lib.c", LIBRARY, &["-fPIC", "-O2"]);
    let mut shared = Command::new(RV.gcc);
    shared.args(["-shared", "-Wl,-soname,libt.so", "-o"]).arg(t.path("libt.so")).arg(library);
    assert_success(&shared.output().unwrap());
    let inputs = [RV.compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), t.path("libt.so")];
    RV.compile(&t, "unit.c", &unit(true), &flags);
    RV.link(&t, false, "out", &["-pie"], &inputs);
    RV.compile(&t, "unit.c", &unit(false), &flags);
    let log = RV.link(&t, false, "out", &["-pie"], &inputs);
    assert!(replaced(&log), "{log}");
    RV.link(&t, false, "fresh", &["-pie"], &inputs);
    assert_eq!(RV.run(&t, "out"), RV.run(&t, "fresh"));
    bald_test_support_incremental::loader_view::assert_loads_like(&t.path("out"), &t.path("fresh"));
    // A GNU link exports what code loads through the GOT, as code that
    // may be in a shared library loads its own globals.
    let t = TestDir::new();
    let flags = ["-fPIC", "-O2"];
    let main = "int twice(int);\nint main(void) { return twice(4); }\n";
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o")];
    let linked = ["-pie", "-Wl,--no-relax"];
    RV.compile(&t, "unit.c", "int a = 1;\nint twice(int x) { return 2 * x + a; }\n", &flags);
    RV.link(&t, false, "out", &linked, &inputs);
    assert_eq!(RV.run(&t, "out").0, Some(9));
    // A new global that is loaded so is exported, as a full link does.
    RV.compile(&t, "unit.c", "int a = 1;\nint b = 2;\nint twice(int x) { return 2 * x + a + b; }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs).0, Some(11));
    // And one that is loaded no longer is exported no longer.
    RV.compile(&t, "unit.c", "int a = 1;\nint b = 2;\nint twice(int x) { return 2 * x + a; }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs).0, Some(9));
    // A definition of an unchanged object that a changed one comes to
    // load is exported, and is no longer once none loads it.
    let t = TestDir::new();
    let held = RV.compile(&t, "held.c", "int c = 5;\nint d = 6;\n", &flags);
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o"), held];
    RV.compile(&t, "unit.c", "extern int c;\nint twice(int x) { return 2 * x + c; }\n", &flags);
    RV.link(&t, false, "out", &linked, &inputs);
    RV.compile(&t, "unit.c", "extern int c, d;\nint twice(int x) { return 2 * x + c + d; }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs).0, Some(19));
    RV.compile(&t, "unit.c", "extern int c;\nint twice(int x) { return 2 * x + c; }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs).0, Some(13));
}

/// A function shorter than a jump (a compressed `ret`) that grows leaves
/// none where it was: it moves, and the object that calls it and takes its
/// address is laid out again, though the link had relaxed its call.
#[test]
fn a_riscv64_function_with_no_room_for_a_jump_moves_with_its_callers() {
    if !RV.cross() {
        return;
    }
    let main = "#include <stdio.h>\nint tiny(int);\nint (*taken)(int) = tiny;\n\
        int main(void) { printf(\"%d %d\\n\", tiny(3), taken(4)); return 0; }\n";
    let t = TestDir::new();
    let flags = ["-fno-pic", "-O1", "-ffunction-sections"];
    let linked = ["-static", "-Wl,--eh-frame-hdr"];
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o")];
    RV.compile(&t, "unit.c", "__attribute__((naked)) int tiny(int x) { __asm__(\"ret\"); }\n", &flags);
    assert!(!replaced(&RV.link(&t, false, "out", &linked, &inputs)));
    assert_eq!(RV.run(&t, "out"), (Some(0), "3 4\n".to_owned()));
    RV.compile(&t, "unit.c", "int tiny(int x) { return x * 3 + 1; }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs), (Some(0), "10 13\n".to_owned()));
}

/// `_start` with a note that marks the object for branch target
/// identification, as the compiler marks the others.
const A64_START: &str = "\t.text\n\t.globl _start\n\t.type _start, %function\n_start:\n\tbti c\n\tbl main\n\
    \tmov x8, #93\n\tsvc #0\n\t.size _start, .-_start\n\t.section .note.gnu.property,\"a\"\n\t.p2align 3\n\
    \t.long 4\n\t.long 16\n\t.long 5\n\t.asciz \"GNU\"\n\t.long 0xc0000000\n\t.long 4\n\t.long 1\n\t.long 0\n";

/// qemu-user enforces branch target identification.
#[test]
fn a_moved_aarch64_function_leaves_a_landing_pad_and_a_branch() {
    if !A64.cross() {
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
        let inputs =
            [A64.compile(&t, "start.S", A64_START, &flags), t.path("unit.o"), A64.compile(&t, "main.c", main, &flags)];
        let link_flags = ["-nostdlib", "-static", "-Wl,--eh-frame-hdr"];
        A64.compile(&t, "unit.c", small, &flags);
        assert!(!replaced(&A64.link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(A64.run(&t, "out").0, Some(18));
        let guarded = readelf_stdout(&["-n"], &t.path("out")).contains("BTI");
        assert_eq!(guarded, protection.ends_with("bti"));
        let was = symbol(&t.path("out"), "f");
        A64.compile(&t, "unit.c", large, &flags);
        // The pointer the other object holds is the function's still, and
        // an indirect call through it lands where it may.
        assert_eq!(A64.relink(&t, false, &link_flags, &inputs).0, Some(20));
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

/// A shared library's code reaches a thread-local through what the loader
/// fills: a descriptor's two words (on AArch64), the pair `__tls_get_addr`
/// is given (on RISC-V), or a slot that holds its offset from the thread
/// pointer. An edit that reads the ones the link made slots for is
/// re-placed; one that needs another, or leaves one unread, links in full.
#[test]
fn a_shared_library_code_reads_thread_locals_through_the_slots_its_link_made() {
    for target in [&A64, &RV] {
        if !target.cross() {
            continue;
        }
        let pic = ["-O0", "-fPIC", "-ffunction-sections", "-fdata-sections"];
        let optimized = [&pic[..], &["-O2"]].concat();
        let t = TestDir::new();
        let main = target.compile(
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
        let mut program = Command::new(target.gcc);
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
        let third = |add: i32| {
            format!("extern {hidden} __thread int quiet;\nint third(int x) {{ return x + {add} + quiet; }}\n")
        };
        for lld in [false, true] {
            let inputs = [
                target.compile(&t, "value.c", &value(500, 0, ""), &pic),
                target.compile(&t, "first.c", &first(10, "counter++ + quiet"), &pic),
                target.compile(&t, "second.c", &second(20), &pic),
                target.compile(&t, "third.c", &third(5), &optimized),
            ];
            let _ = std::fs::remove_file(t.path("cache"));
            assert!(!replaced(&target.link(&t, lld, "libuse.so", &["-shared"], &inputs)));
            assert_eq!(target.run(&t, "program").1, "581 3022 584 79\n");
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
                target.compile(&t, file, &source, if file == "third.c" { &optimized } else { &pic });
                let log = target.link(&t, lld, "libuse.so", &["-shared"], &inputs);
                // (An edit that moves nothing is patched where it is.)
                assert_eq!(replaced(&log) || log.contains("patch-link"), patched, "lld {lld}, {says}: {log}");
                assert_eq!(target.run(&t, "program").1, says, "lld {lld}: {log}");
                target.link(&t, lld, "fresh", &["-shared"], &inputs);
                assert_loads_like(&t.path("libuse.so"), &t.path("fresh"));
            }
        }
    }
}

/// A GNU link of a shared library has the loader give the address of a
/// protected export, in the slot that holds it. An object that stops
/// taking the address may have been the last to: a full link then has no
/// such slot, and nothing for the loader to bind in it, so the edit links
/// in full, as one that still takes the address does.
#[test]
fn an_edit_that_stops_taking_a_protected_exports_address_links_in_full() {
    if !RV.cross() {
        return;
    }
    let pic = ["-O1", "-fPIC", "-ffunction-sections"];
    let t = TestDir::new();
    let hub = |takes: bool, add: i32| {
        let taken = if takes { "int (*taken(void))(int) { return shown; }\n" } else { "" };
        format!("int shown(int);\n{taken}int through(int x) {{ return shown(x) + {add}; }}\n")
    };
    let shown = "__attribute__((visibility(\"protected\"))) int shown(int x) { return x * 2; }\n";
    let inputs = [RV.compile(&t, "shown.c", shown, &pic), RV.compile(&t, "hub.c", &hub(true, 1), &pic)];
    assert!(!replaced(&RV.link(&t, false, "libuse.so", &["-shared"], &inputs)));
    for (takes, add, patched, why) in [
        // (A constant alone is patched where it is, whatever reads it.)
        (true, 20, true, ""),
        (false, 20, false, "an edited object took the address of a protected export"),
        (false, 300, true, ""),
        (true, 300, false, "a full link has the loader give the address of shown"),
    ] {
        RV.compile(&t, "hub.c", &hub(takes, add), &pic);
        let log = RV.link(&t, false, "libuse.so", &["-shared"], &inputs);
        assert_eq!(replaced(&log) || log.contains("patch-link"), patched, "{takes} {add}: {log}");
        assert!(log.contains(why), "{takes} {add}: {log}");
        RV.link(&t, false, "fresh", &["-shared"], &inputs);
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh"));
    }
}

/// GNU ld exports a program's definition of a name a library it loads
/// defines too, whatever loads it: an edit to code that only calls it
/// leaves the export as it is, and the image is re-placed.
#[test]
fn an_export_that_overrides_a_librarys_definition_stands_through_an_edit() {
    if !RV.cross() {
        return;
    }
    let t = TestDir::new();
    let library = RV.compile(
        &t,
        "lib.c",
        "int twice(int x) { return x * 2; }\nint lib_use(int x) { return twice(x); }\n",
        &["-fPIC", "-O2"],
    );
    let mut shared = Command::new(RV.gcc);
    shared.args(["-shared", "-Wl,-soname,libd.so", "-o"]).arg(t.path("libd.so")).arg(library);
    assert_success(&shared.output().unwrap());
    let main = "#include <stdio.h>\nint twice(int x) { return x * 3; }\nint lib_use(int), user(int);\n\
        int main(void) { printf(\"%d %d\\n\", lib_use(2), user(2)); return 0; }\n";
    let flags = ["-fPIE", "-O2"];
    let unit = |grown: &str| format!("int twice(int);\nint user(int x) {{ {grown}return twice(x) + 1; }}\n");
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o"), t.path("libd.so")];
    let linked = ["-pie", "-Wl,--no-relax"];
    RV.compile(&t, "unit.c", &unit(""), &flags);
    assert!(!replaced(&RV.link(&t, false, "out", &linked, &inputs)));
    assert_eq!(RV.run(&t, "out"), (Some(0), "6 7\n".to_owned()));
    let exported = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
    assert!(exported.lines().any(|line| line.ends_with(" twice") && !line.contains(" UND ")), "{exported}");
    RV.compile(&t, "unit.c", &unit("int s = 0; for (int i = 0; i < 4; i++) s += twice(i) ^ 5; x += s; "), &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs), (Some(0), "6 85\n".to_owned()));
}

/// An archive member's code the image has loads `x` through the GOT, so a
/// GNU link exports it. An edit stops loading `x` itself and calls a
/// function of the member the link had collected: the patch adds that
/// section to the member, whose sections the image has still load `x`,
/// and the export stays.
#[test]
fn a_member_a_patch_adds_to_still_loads_what_it_exports() {
    if !RV.cross() {
        return;
    }
    let t = TestDir::new();
    let flags = ["-fPIC", "-O2", "-ffunction-sections", "-fdata-sections"];
    let member =
        RV.compile(&t, "m.c", "int x = 4;\nint a(int v) { return v + x; }\nint b(int v) { return v * 3; }\n", &flags);
    let archive = t.path("libm.a");
    let mut ar = Command::new("riscv64-linux-gnu-ar");
    assert_success(&ar.arg("rcs").arg(&archive).arg(member).output().unwrap());
    let main = "int f(int);\nint main(void) { return f(1); }\n";
    let inputs = [RV.compile(&t, "main.c", main, &flags), t.path("unit.o"), archive];
    let linked = ["-pie", "-Wl,--gc-sections", "-Wl,--no-relax"];
    RV.compile(&t, "unit.c", "extern int x;\nint a(int);\nint f(int v) { return a(v) + x; }\n", &flags);
    RV.link(&t, false, "out", &linked, &inputs);
    assert_eq!(RV.run(&t, "out").0, Some(9));
    RV.compile(&t, "unit.c", "int a(int), b(int);\nint f(int v) { return a(v) + b(v); }\n", &flags);
    assert_eq!(RV.relink(&t, false, &linked, &inputs).0, Some(8));
    let exported = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
    assert!(exported.lines().any(|line| line.ends_with(" x") && !line.contains(" UND ")), "{exported}");
}
