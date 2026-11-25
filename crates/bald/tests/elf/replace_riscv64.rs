#![cfg(not(windows))]

mod replace_cross;

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{read_at_va, readelf_stdout};
use bald_test_support_elf::elf_harness::assert_success;
use bald_test_support_incremental::loader_view::assert_loads_like;
use replace_cross::{
    LIBRARY, MAIN, compile, cross, exceptions_unwind_through_re_placed_code, link, re_place_a_pie, relink, replaced,
    run, shared_library, shared_library_code_reads_thread_locals_through_the_slots_its_link_made, symbol, unit,
};
use std::process::Command;

const GCC: &str = "riscv64-linux-gnu-gcc";
const GXX: &str = "riscv64-linux-gnu-g++";
const QEMU: &str = "qemu-riscv64-static";
const SYSROOT: &str = "/usr/riscv64-linux-gnu";

/// A link's relaxation shortens code by what its own layout decides, and
/// with it the size of each function the image exports: of `main`, and of
/// every function another object loads the address of, in a GNU link. So
/// the image is re-placed where the link relaxes nothing, where the
/// objects leave it nothing to relax, or where it exports no function.
#[test]
fn a_riscv64_pie_is_re_placed_as_a_full_link_lays_it_out() {
    if !cross() {
        return;
    }
    let cases: [(bool, &[&str], &[&str]); 4] = [
        (false, &["-fPIE"], &["-pie", "-Wl,--no-relax"]),
        (false, &["-fPIE", "-mno-relax"], &["-pie"]),
        (true, &["-fPIE"], &["-pie"]),
        (true, &["-fPIE", "-ffunction-sections", "-falign-functions=16"], &["-pie", "-Wl,--gc-sections"]),
    ];
    for (lld, compiled, linked) in cases {
        re_place_a_pie(lld, &[compiled, &["-O2", "-g"]].concat(), linked, unit);
    }
}

/// A static executable exports nothing, so the image is re-placed though
/// its link relaxes: with code that asks for alignments, whose padding a
/// link trims, and with code that leaves a link nothing to relax.
#[test]
fn a_static_riscv64_executable_is_re_placed_though_its_link_relaxes() {
    if !cross() {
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
        let inputs = [compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), compile(&t, "lib.c", LIBRARY, &flags)];
        compile(&t, "unit.c", &unit(true), &flags);
        assert!(!replaced(&link(&t, false, "out", &["-static", "-Wl,--eh-frame-hdr"], &inputs)));
        assert_eq!(run(&t, "out"), (Some(0), "88 102 1 31\n".to_owned()));
        // A static program's library reads thread-local data in more
        // objects than a template is laid out afresh for: the edit leaves
        // the template as it is.
        let edited = unit(false)
            .replace("__thread long tl_new __attribute__((aligned(32))) = 1000;\n", "")
            .replace(" + (int)tl_new", "")
            .replace(" tl_new += x;", "");
        compile(&t, "unit.c", &edited, &flags);
        let ran = relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs);
        assert_eq!(ran.0, Some(0), "{compiled:?}");
        assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}");
        compile(&t, "unit.c", &edited.replace("return 93;", "return 94;"), &flags);
        relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs);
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
    if !cross() {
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
        compile(&t, "unit.c", &library_unit(true), &flags);
        assert!(!replaced(&link(&t, false, "libu.so", &linked, &inputs)));
        let program = compile(&t, "main.c", main, &["-fPIE", "-O2"]);
        let mut driver = Command::new(GCC);
        driver.arg(program).arg(t.path("libu.so")).arg("-o").arg(t.path("prog"));
        assert_success(&driver.output().unwrap());
        assert_eq!(run(&t, "prog"), (Some(0), "18 22 1 31\n".to_owned()));
        for edit in ["return 93;", "return 94;"] {
            compile(&t, "unit.c", &library_unit(false).replace("return 93;", edit), &flags);
            let log = link(&t, false, "libu.so", &linked, &inputs);
            assert!(replaced(&log), "{linked:?}: {log}");
            link(&t, false, "fresh", &linked, &inputs);
            assert_loads_like(&t.path("libu.so"), &t.path("fresh"));
            let ran = run(&t, "prog");
            assert!(ran.1.starts_with("edited\nedited\n"), "{ran:?}: {log}");
            // The same program with the full link's library.
            std::fs::create_dir_all(t.path("full")).unwrap();
            std::fs::copy(t.path("fresh"), t.path("full/libu.so")).unwrap();
            let mut command = Command::new(QEMU);
            command.args(["-L", SYSROOT, "-E"]).arg(format!("LD_LIBRARY_PATH={}", t.path("full").display()));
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

/// A function that outgrows its place moves, and its old address, which
/// another object holds and calls through, jumps to it: by a `jal` where
/// that reaches, which changes no register, and farther through `t3`.
#[test]
fn a_moved_riscv64_function_leaves_a_jump_to_its_body() {
    if !cross() {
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
        let inputs = [compile(&t, "start.S", START, &flags), t.path("unit.o"), compile(&t, "main.c", &main, &flags)];
        let link_flags = ["-nostdlib", "-static", "-Wl,--eh-frame-hdr"];
        compile(&t, "unit.c", small, &flags);
        assert!(!replaced(&link(&t, false, "out", &link_flags, &inputs)));
        assert_eq!(run(&t, "out").0, Some(18));
        let was = symbol(&t.path("out"), "f");
        compile(&t, "unit.c", large, &flags);
        // The pointer the other object holds is the function's still.
        assert_eq!(relink(&t, false, &link_flags, &inputs).0, Some(20), "{arch} {far}");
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
    if !cross() {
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
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o")];
    compile(&t, "unit.c", first, &flags);
    assert!(!replaced(&link(&t, false, "out", &["-static", "-Wl,--eh-frame-hdr"], &inputs)));
    assert_eq!(run(&t, "out"), (Some(0), "10 5\n".to_owned()));
    compile(&t, "unit.c", edited, &flags);
    assert_eq!(relink(&t, false, &["-static", "-Wl,--eh-frame-hdr"], &inputs), (Some(0), "110 101\n".to_owned()));
}

/// Exceptions unwind through re-placed code: its new frame descriptions,
/// whose ranges and advances RISC-V gives as pairs of labels, its landing
/// pads and its tables.
#[test]
fn exceptions_unwind_through_re_placed_riscv64_code() {
    exceptions_unwind_through_re_placed_code(&[("-fno-pic", "-static"), ("-fPIE", "-pie")]);
}

/// Where a patch cannot leave what a full link would, the link runs in
/// full, and says why; what a GNU link exports for loads through the GOT
/// follows the loads.
#[test]
fn what_a_riscv64_patch_cannot_match_links_in_full() {
    if !cross() {
        return;
    }
    // A GNU link exports `fa`, whose address another object loads. A
    // full link's relaxation would leave its code shorter than the patch
    // does: the size the image gives it is layout, and the patch is made.
    let t = TestDir::new();
    let flags = ["-fPIE", "-O2"];
    let library = compile(&t, "lib.c", LIBRARY, &["-fPIC", "-O2"]);
    shared_library(&t, "libt.so", library);
    let inputs = [compile(&t, "main.c", MAIN, &flags), t.path("unit.o"), t.path("libt.so")];
    compile(&t, "unit.c", &unit(true), &flags);
    link(&t, false, "out", &["-pie"], &inputs);
    compile(&t, "unit.c", &unit(false), &flags);
    let log = link(&t, false, "out", &["-pie"], &inputs);
    assert!(replaced(&log), "{log}");
    link(&t, false, "fresh", &["-pie"], &inputs);
    assert_eq!(run(&t, "out"), run(&t, "fresh"));
    assert_loads_like(&t.path("out"), &t.path("fresh"));
    // A GNU link exports what code loads through the GOT, as code that
    // may be in a shared library loads its own globals.
    let t = TestDir::new();
    let flags = ["-fPIC", "-O2"];
    let main = "int twice(int);\nint main(void) { return twice(4); }\n";
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o")];
    let linked = ["-pie", "-Wl,--no-relax"];
    compile(&t, "unit.c", "int a = 1;\nint twice(int x) { return 2 * x + a; }\n", &flags);
    link(&t, false, "out", &linked, &inputs);
    assert_eq!(run(&t, "out").0, Some(9));
    // A new global that is loaded so is exported, as a full link does.
    compile(&t, "unit.c", "int a = 1;\nint b = 2;\nint twice(int x) { return 2 * x + a + b; }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs).0, Some(11));
    // And one that is loaded no longer is exported no longer.
    compile(&t, "unit.c", "int a = 1;\nint b = 2;\nint twice(int x) { return 2 * x + a; }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs).0, Some(9));
    // A definition of an unchanged object that a changed one comes to
    // load is exported, and is no longer once none loads it.
    let t = TestDir::new();
    let held = compile(&t, "held.c", "int c = 5;\nint d = 6;\n", &flags);
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o"), held];
    compile(&t, "unit.c", "extern int c;\nint twice(int x) { return 2 * x + c; }\n", &flags);
    link(&t, false, "out", &linked, &inputs);
    compile(&t, "unit.c", "extern int c, d;\nint twice(int x) { return 2 * x + c + d; }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs).0, Some(19));
    compile(&t, "unit.c", "extern int c;\nint twice(int x) { return 2 * x + c; }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs).0, Some(13));
}

/// A function shorter than a jump (a compressed `ret`) that grows leaves
/// none where it was: it moves, and the object that calls it and takes its
/// address is laid out again, though the link had relaxed its call.
#[test]
fn a_riscv64_function_with_no_room_for_a_jump_moves_with_its_callers() {
    if !cross() {
        return;
    }
    let main = "#include <stdio.h>\nint tiny(int);\nint (*taken)(int) = tiny;\n\
        int main(void) { printf(\"%d %d\\n\", tiny(3), taken(4)); return 0; }\n";
    let t = TestDir::new();
    let flags = ["-fno-pic", "-O1", "-ffunction-sections"];
    let linked = ["-static", "-Wl,--eh-frame-hdr"];
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o")];
    compile(&t, "unit.c", "__attribute__((naked)) int tiny(int x) { __asm__(\"ret\"); }\n", &flags);
    assert!(!replaced(&link(&t, false, "out", &linked, &inputs)));
    assert_eq!(run(&t, "out"), (Some(0), "3 4\n".to_owned()));
    compile(&t, "unit.c", "int tiny(int x) { return x * 3 + 1; }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs), (Some(0), "10 13\n".to_owned()));
}

/// A shared library's code reaches a thread-local through what the loader
/// fills: the pair `__tls_get_addr` is given,
/// or a slot that holds its offset from the thread pointer. An edit that reads the ones the link made
/// slots for is re-placed; one that needs another, or leaves one unread,
/// links in full.
#[test]
fn a_riscv_shared_library_code_reads_thread_locals_through_the_slots_its_link_made() {
    shared_library_code_reads_thread_locals_through_the_slots_its_link_made();
}

/// A GNU link of a shared library has the loader give the address of a
/// protected export, in the slot that holds it. An object that stops
/// taking the address may have been the last to: a full link then has no
/// such slot, and nothing for the loader to bind in it, so the edit links
/// in full, as one that still takes the address does.
#[test]
fn an_edit_that_stops_taking_a_protected_exports_address_links_in_full() {
    if !cross() {
        return;
    }
    let pic = ["-O1", "-fPIC", "-ffunction-sections"];
    let t = TestDir::new();
    let hub = |takes: bool, add: i32| {
        let taken = if takes { "int (*taken(void))(int) { return shown; }\n" } else { "" };
        format!("int shown(int);\n{taken}int through(int x) {{ return shown(x) + {add}; }}\n")
    };
    let shown = "__attribute__((visibility(\"protected\"))) int shown(int x) { return x * 2; }\n";
    let inputs = [compile(&t, "shown.c", shown, &pic), compile(&t, "hub.c", &hub(true, 1), &pic)];
    assert!(!replaced(&link(&t, false, "libuse.so", &["-shared"], &inputs)));
    for (takes, add, patched, why) in [
        // (A constant alone is patched where it is, whatever reads it.)
        (true, 20, true, ""),
        (false, 20, false, "an edited object took the address of a protected export"),
        (false, 300, true, ""),
        (true, 300, false, "a full link has the loader give the address of shown"),
    ] {
        compile(&t, "hub.c", &hub(takes, add), &pic);
        let log = link(&t, false, "libuse.so", &["-shared"], &inputs);
        assert_eq!(replaced(&log) || log.contains("patch-link"), patched, "{takes} {add}: {log}");
        assert!(log.contains(why), "{takes} {add}: {log}");
        link(&t, false, "fresh", &["-shared"], &inputs);
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh"));
    }
}

/// GNU ld exports a program's definition of a name a library it loads
/// defines too, whatever loads it: an edit to code that only calls it
/// leaves the export as it is, and the image is re-placed.
#[test]
fn an_export_that_overrides_a_librarys_definition_stands_through_an_edit() {
    if !cross() {
        return;
    }
    let t = TestDir::new();
    let library = compile(
        &t,
        "lib.c",
        "int twice(int x) { return x * 2; }\nint lib_use(int x) { return twice(x); }\n",
        &["-fPIC", "-O2"],
    );
    shared_library(&t, "libd.so", library);
    let main = "#include <stdio.h>\nint twice(int x) { return x * 3; }\nint lib_use(int), user(int);\n\
        int main(void) { printf(\"%d %d\\n\", lib_use(2), user(2)); return 0; }\n";
    let flags = ["-fPIE", "-O2"];
    let unit = |grown: &str| format!("int twice(int);\nint user(int x) {{ {grown}return twice(x) + 1; }}\n");
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o"), t.path("libd.so")];
    let linked = ["-pie", "-Wl,--no-relax"];
    compile(&t, "unit.c", &unit(""), &flags);
    assert!(!replaced(&link(&t, false, "out", &linked, &inputs)));
    assert_eq!(run(&t, "out"), (Some(0), "6 7\n".to_owned()));
    let exported = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
    assert!(exported.lines().any(|line| line.ends_with(" twice") && !line.contains(" UND ")), "{exported}");
    compile(&t, "unit.c", &unit("int s = 0; for (int i = 0; i < 4; i++) s += twice(i) ^ 5; x += s; "), &flags);
    assert_eq!(relink(&t, false, &linked, &inputs), (Some(0), "6 85\n".to_owned()));
}

/// An archive member's code the image has loads `x` through the GOT, so a
/// GNU link exports it. An edit stops loading `x` itself and calls a
/// function of the member the link had collected: the patch adds that
/// section to the member, whose sections the image has still load `x`,
/// and the export stays.
#[test]
fn a_member_a_patch_adds_to_still_loads_what_it_exports() {
    if !cross() {
        return;
    }
    let t = TestDir::new();
    let flags = ["-fPIC", "-O2", "-ffunction-sections", "-fdata-sections"];
    let member =
        compile(&t, "m.c", "int x = 4;\nint a(int v) { return v + x; }\nint b(int v) { return v * 3; }\n", &flags);
    let archive = t.path("libm.a");
    let mut ar = Command::new("riscv64-linux-gnu-ar");
    assert_success(&ar.arg("rcs").arg(&archive).arg(member).output().unwrap());
    let main = "int f(int);\nint main(void) { return f(1); }\n";
    let inputs = [compile(&t, "main.c", main, &flags), t.path("unit.o"), archive];
    let linked = ["-pie", "-Wl,--gc-sections", "-Wl,--no-relax"];
    compile(&t, "unit.c", "extern int x;\nint a(int);\nint f(int v) { return a(v) + x; }\n", &flags);
    link(&t, false, "out", &linked, &inputs);
    assert_eq!(run(&t, "out").0, Some(9));
    compile(&t, "unit.c", "int a(int), b(int);\nint f(int v) { return a(v) + b(v); }\n", &flags);
    assert_eq!(relink(&t, false, &linked, &inputs).0, Some(8));
    let exported = readelf_stdout(&["--dyn-syms", "-W"], &t.path("out"));
    assert!(exported.lines().any(|line| line.ends_with(" x") && !line.contains(" UND ")), "{exported}");
}
