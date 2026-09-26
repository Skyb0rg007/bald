//! Mach-O backend tests: diagnostics.

use bald_test_support_macho::macho::*;
use std::{path::Path, process::Command};

/// `-demangle` changes C++ spellings in diagnostics without changing the
/// symbol names stored in the object or output. Exercise both failure paths:
/// undefined references are found while applying relocations, while duplicate
/// definitions are rejected during symbol resolution (including under `-r`).
#[test]
fn demangle_renders_cpp_symbols_in_diagnostics() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let missing = t.cc(
        "missing.cpp",
        "int missing(int);\nint main(){ return missing(42); }\n",
    );

    let (_, raw) = t.link_to("missing-raw.out", &[&missing], &["-static"]);
    assert!(!raw.status.success(), "an undefined C++ symbol linked");
    let raw = String::from_utf8_lossy(&raw.stderr);
    assert!(
        raw.contains("__Z7missingi") && !raw.contains("missing(int)"),
        "raw diagnostic did not retain the Mach-O symbol spelling:\n{raw}"
    );

    let (_, readable) = t.link_to(
        "missing-readable.out",
        &[&missing],
        &["-demangle", "-static"],
    );
    assert!(!readable.status.success(), "an undefined C++ symbol linked");
    let readable = String::from_utf8_lossy(&readable.stderr);
    assert!(
        readable.contains("missing(int)") && !readable.contains("__Z7missingi"),
        "-demangle did not render the undefined C++ symbol:\n{readable}"
    );

    let a = t.cc("duplicate-a.cpp", "int duplicate(int x){ return x + 1; }\n");
    let b = t.cc("duplicate-b.cpp", "int duplicate(int x){ return x + 2; }\n");
    for (label, extra) in [
        ("final", &["-demangle", "-static"][..]),
        ("partial", &["-r", "-demangle"][..]),
    ] {
        let (_, output) = t.link_to(&format!("duplicate-{label}.out"), &[&a, &b], extra);
        assert!(!output.status.success(), "{label} link accepted duplicates");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("duplicate(int)") && !error.contains("__Z9duplicatei"),
            "{label} link did not demangle its duplicate diagnostic:\n{error}"
        );
    }
}

/// A debug map is read by whoever consumes it, not by the linker, so both the
/// source it names and the object it points at have to make sense from
/// somewhere else.
///
/// Two separate failures live here. DWARF 5 records a compile unit's name with
/// `DW_FORM_strx*`, an index into `.debug_str_offsets` — which the reader used
/// to give up on, so every `N_SO` named the OBJECT file rather than the source.
/// And an `N_OSO` holding the path as it appeared on the command line makes
/// `dsymutil` fail outright from any other directory.
#[test]
fn debug_map_names_the_source_and_an_absolute_object_path() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let src = t.path("srcname.c");
    std::fs::write(
        &src,
        "int srcname_fn(int x){ return x + 1; }\nint main(void){ return srcname_fn(6); }\n",
    )
    .unwrap();
    let obj = t.path("srcname.o");
    // -gdwarf-5 is the point of the exercise, not incidental: with the
    // harness's usual `-target arm64-apple-macos11 -g`, clang emits DWARF 4
    // and DW_AT_name as DW_FORM_strp, which the reader always handled. The
    // form that was NOT handled is DWARF 5's DW_FORM_strx*, and asking for it
    // explicitly is what makes this test about that. (An earlier version of
    // it did not, and passed with the fix reverted.)
    //
    // Compiled with a RELATIVE input path, from the temp dir, so the compile
    // unit's DW_AT_name is the bare "srcname.c" and only DW_AT_comp_dir says
    // where it lives — which is the case that needs both halves.
    let cc = Command::new("clang")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-gdwarf-5",
            "-O0",
            "-c",
            "srcname.c",
            "-o",
            "srcname.o",
        ])
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    // Verify the premise rather than assume it: if this toolchain does not
    // produce a strx form here, the test proves nothing and should say so.
    let abbrev = llvm_tool("llvm-dwarfdump")
        .arg("--debug-abbrev")
        .arg(&obj)
        .output()
        .unwrap();
    let abbrev = String::from_utf8_lossy(&abbrev.stdout);
    assert!(
        abbrev
            .lines()
            .any(|l| l.contains("DW_AT_name") && l.contains("DW_FORM_strx")),
        "this clang emits no DW_FORM_strx for DW_AT_name, so the case under test \
         is not present:\n{abbrev}"
    );

    let stabs = |p: &Path| -> String {
        let o = llvm_tool("llvm-nm")
            .args(["-a", "-p"])
            .arg(p)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    for (what, args) in [
        ("-r", vec!["-r"]),
        (
            "executable",
            vec!["-lSystem", "-L", &format!("{sdk}/usr/lib")],
        ),
    ] {
        // Run FROM the temp directory naming the object RELATIVELY, which is
        // how a build system invokes a linker and the only way the N_OSO
        // assertion below means anything: given an absolute path on the
        // command line the entry is absolute whether or not anything makes it
        // so. (An earlier version passed absolute paths and passed with the
        // fix reverted.)
        let name = format!("dm_{}.out", what.trim_start_matches('-'));
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["-o", &name])
            .args(&args)
            .arg("srcname.o")
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        let outp = t.path(&name);
        assert!(
            out.status.success(),
            "bald {what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = stabs(&outp);
        // N_SO must name the SOURCE, not the object. `-r` writes ld64's
        // dir-then-basename pair and the executable path one full path, so
        // this asks only that some N_SO ends at the .c file.
        assert!(
            text.lines()
                .any(|l| l.contains(" SO ") && l.trim_end().ends_with("srcname.c")),
            "{what}: debug map names no source file (DW_FORM_strx unresolved?):\n{text}"
        );
        // N_OSO must be absolute, or dsymutil cannot find it from elsewhere.
        let oso = text
            .lines()
            .find(|l| l.contains("OSO "))
            .and_then(|l| l.split("OSO ").nth(1))
            .unwrap_or("")
            .trim()
            .to_string();
        assert!(
            oso.starts_with('/') && oso.ends_with("srcname.o"),
            "{what}: N_OSO is {oso:?}, which will not resolve from another directory"
        );
    }

    // End to end from a directory that is not the build one: dsymutil has to
    // find the object through the map and produce line info for the source.
    let (partial, _) = t.link_to("dm_r_again", &[&obj], &["-r"]);
    let exe = t.path("dm_exe");
    assert!(
        Command::new("clang")
            .arg(&partial)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap()
            .success()
    );
    let dsym = t.path("elsewhere.dSYM");
    let ds = Command::new("dsymutil")
        .arg(&exe)
        .arg("-o")
        .arg(&dsym)
        .current_dir("/")
        .output()
        .unwrap();
    assert!(
        ds.status.success(),
        "dsymutil: {}",
        String::from_utf8_lossy(&ds.stderr)
    );
    let dwarf = dsym
        .join("Contents/Resources/DWARF")
        .join(exe.file_name().unwrap());
    let dump = llvm_tool("llvm-dwarfdump")
        .arg("--debug-info")
        .arg(&dwarf)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&dump.stdout).contains("srcname.c"),
        "dsymutil run from / could not follow the debug map back to the object; \
         stderr: {}",
        String::from_utf8_lossy(&ds.stderr)
    );
}

/// Four ld64 flags that bald accepted and then did nothing about. Each was
/// implemented for ELF already, so the Mach-O path was not "unsupported" but
/// silently different — the same shape as `-r` before it was written.
#[test]
fn map_init_strip_and_trace_are_honoured() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let o = t.cc(
        "flags.c",
        "int fl_helper(int x){ return x*3; }\nint main(void){ return fl_helper(2)+1; }\n",
    );

    // --- -map: a link map naming the inputs, sections and symbol sizes.
    let map = t.path("out.map");
    let (_, out) = t.link(
        &[&o],
        &["-map", map.to_str().unwrap(), libs[0], libs[1], libs[2]],
    );
    assert!(
        out.status.success(),
        "bald -map: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = std::fs::read_to_string(&map).expect("-map wrote no file");
    for want in [
        "# Object files:",
        "# Sections:",
        "# Symbols:",
        "__TEXT\t__text",
    ] {
        assert!(text.contains(want), "map is missing {want:?}:\n{text}");
    }
    // A size of zero for every symbol is the failure mode that looks like a
    // map but is not one, so check the sizes are real.
    let helper = text
        .lines()
        .find(|l| l.ends_with("_fl_helper"))
        .unwrap_or_else(|| panic!("no _fl_helper in the map:\n{text}"));
    let size = helper.split('\t').nth(1).unwrap_or("0x0");
    assert_ne!(
        size.trim(),
        "0x00000000",
        "map gives _fl_helper zero size:\n{text}"
    );

    // --- -S: no debug map. The image must still run.
    let dbg_o = {
        let s = t.path("flagsg.c");
        std::fs::write(
            &s,
            "int g_fn(int x){ return x+1; }\nint main(void){ return g_fn(5); }\n",
        )
        .unwrap();
        let out = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-g", "-O0", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(s.with_extension("o"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        s.with_extension("o")
    };
    let stabs = |p: &Path| -> usize {
        let o = llvm_tool("llvm-nm")
            .args(["-a", "-p"])
            .arg(p)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.contains(" - "))
            .count()
    };
    let (plain, out) = t.link_to("dbg_plain", &[&dbg_o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stabs(&plain) > 0,
        "the -g link carries no debug map, so -S proves nothing"
    );
    let (stripped, out) = t.link_to(
        "dbg_stripped",
        &[&dbg_o],
        &["-S", libs[0], libs[1], libs[2]],
    );
    assert!(
        out.status.success(),
        "bald -S: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stabs(&stripped), 0, "-S left the debug map in place");
    assert_eq!(
        Command::new(&stripped).status().unwrap().code(),
        Some(6),
        "-S broke the image"
    );

    // --- -t: name each input as it is read.
    let (_, out) = t.link(&[&o], &["-t", libs[0], libs[1], libs[2]]);
    assert!(
        out.status.success(),
        "bald -t: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(
        listed.contains("flags.o"),
        "-t named no input files: {listed:?}"
    );
}

/// `-init` names a function to run when the image loads. Checked by actually
/// loading it: ld64 records the symbol in `__TEXT,__init_offsets`, and an
/// entry that is merely present but never called would pass any structural
/// test while doing nothing.
#[test]
fn init_flag_runs_the_named_function_at_load() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let lib = t.cc(
        "initlib.c",
        "static int ran = 0;\nvoid my_init(void){ ran = 1; }\nint get_ran(void){ return ran; }\n",
    );
    let (dylib, out) = t.link_to(
        "libinit.dylib",
        &[&lib],
        &["-dylib", "-init", "_my_init", libs[0], libs[1], libs[2]],
    );
    assert!(
        out.status.success(),
        "bald -init: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // dlopen it and ask whether the initialiser ran.
    let host_src = t.path("inithost.c");
    std::fs::write(
        &host_src,
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c, char**v){ void *h = dlopen(v[1], RTLD_NOW);\n\
           if(!h){ fprintf(stderr, \"dlopen: %s\\n\", dlerror()); return 2; }\n\
           int (*g)(void) = (int(*)(void))dlsym(h, \"get_ran\");\n\
           return g ? g() : 3; }\n",
    )
    .unwrap();
    let host = t.path("inithost");
    let cc = Command::new("clang")
        .arg(&host_src)
        .arg("-o")
        .arg(&host)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let run = Command::new(&host).arg(&dylib).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(1),
        "the -init function did not run at load (2 = dlopen failed, 3 = no get_ran, \
         0 = loaded but the initialiser never fired): {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // And a name nothing defines is a command-line mistake, as ld64 says too.
    let (_, out) = t.link_to(
        "bad.dylib",
        &[&lib],
        &["-dylib", "-init", "_nope", libs[0], libs[1], libs[2]],
    );
    assert!(!out.status.success(), "-init accepted an undefined symbol");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("_nope"),
        "unhelpful error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `-init` is itself a liveness edge. No input relocation needs to reference
/// the function, so `-dead_strip` must root it before laying out the output.
#[test]
fn dead_strip_keeps_the_init_function() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let init_object = t.cc(
        "dead_init.c",
        "extern int ran;\nvoid dead_init(void){ ran = 40; }\n",
    );
    let main_object = t.cc(
        "dead_main.c",
        "int ran = 0;\nint main(void){ return ran + 2; }\n",
    );
    let archive = t.path("libdeadinit.a");
    let ar = Command::new("ar")
        .args(["crus"])
        .arg(&archive)
        .arg(&init_object)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );
    let (exe, out) = t.link(
        &[&main_object, &archive],
        &[
            "-dead_strip",
            "-init",
            "_dead_init",
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald -dead_strip -init: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(exe).status().unwrap().code(),
        Some(42),
        "-dead_strip removed or failed to run the -init function"
    );
}

/// `-why_load` names the symbol that pulled each archive member in. The
/// reason is only knowable inside the reachability fixpoint — once a member is
/// an ordinary object nothing records why it joined — so this is a real
/// feature rather than a report over existing state.
#[test]
fn why_load_names_the_symbol_that_pulled_each_member() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    // A chain: main wants _mid, the member defining _mid wants _deep. Both
    // pulls must be reported, and the member nothing wants must not be.
    let deep = t.cc("wl_deep.c", "int wl_deep(void){ return 9; }\n");
    let mid = t.cc(
        "wl_mid.c",
        "int wl_deep(void);\nint wl_mid(void){ return wl_deep(); }\n",
    );
    let idle = t.cc("wl_idle.c", "int wl_idle(void){ return 0; }\n");
    let main_o = t.cc(
        "wl_main.c",
        "int wl_mid(void);\nint main(void){ return wl_mid(); }\n",
    );

    let archive = t.path("libwl.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .args([&deep, &mid, &idle])
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );

    let (_, out) = t.link(&[&main_o, &archive], &["-why_load", "-r"]);
    assert!(
        out.status.success(),
        "bald -why_load: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);

    assert!(
        text.contains("'_wl_mid' caused load of") && text.contains("wl_mid.o"),
        "-why_load did not report the member main needed:\n{text}"
    );
    // The transitive one matters most: it is the answer someone runs this
    // flag to get, and it comes from a later round of the fixpoint.
    assert!(
        text.contains("'_wl_deep' caused load of") && text.contains("wl_deep.o"),
        "-why_load did not report the member pulled in by another member:\n{text}"
    );
    assert!(
        !text.contains("wl_idle.o"),
        "-why_load reported a member that nothing pulled in:\n{text}"
    );
}

/// A reference already satisfied by an eager object must not pull a second,
/// conflicting definition out of an archive. Archive reachability therefore
/// needs the definitions as well as the undefined symbols from eager inputs.
#[test]
fn eager_definition_prevents_archive_duplicate_from_being_pulled() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let main_o = t.cc(
        "ed_main.c",
        "int ed_choice(void); int main(void){ return ed_choice(); }\n",
    );
    let eager = t.cc("ed_eager.c", "int ed_choice(void){ return 1; }\n");
    let duplicate = t.cc("ed_duplicate.c", "int ed_choice(void){ return 2; }\n");
    let archive = t.path("libed.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&duplicate)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );

    let (_, out) = t.link(&[&main_o, &eager, &archive], &["-why_load", "-r"]);
    assert!(
        out.status.success(),
        "bald pulled a duplicate definition: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("ed_duplicate.o"),
        "-why_load reports an archive member whose symbol was already defined"
    );
}

/// `main` living in a static library is a root even though no relocation
/// names it — the linker itself is what needs it. Every C++ test harness
/// ships one (gtest_main, Catch2, {fmt}'s test-main), so without this the
/// link dies with "entry symbol not found" while the definition sits
/// unexamined in an archive already on the command line.
#[test]
fn entry_symbol_pulls_its_archive_member() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let m = t.cc(
        "em_main.c",
        "int em_worker(void);\nint main(void){ return em_worker(); }\n",
    );
    let w = t.cc("em_worker.c", "int em_worker(void){ return 42; }\n");
    let archive = t.path("libem.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&m)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );
    // Nothing references _main; only the archive defines it.
    let refs = llvm_tool("llvm-nm").arg(&w).output().unwrap();
    assert!(
        !String::from_utf8_lossy(&refs.stdout).contains("_main"),
        "the object must not reference _main, or this proves nothing"
    );

    let (exe, out) = t.link(
        &[&w, &archive],
        &["-lSystem", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald could not find _main in an archive: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
}

/// A rebased pointer may carry a TAG in its top byte, and the chained-fixup
/// format keeps it in a separate `high8` field rather than in the 36-bit
/// target. Masking the target to 36 bits without extracting it silently drops
/// the tag.
///
/// This is not a corner case: libc++ sets the top bit of
/// `type_info::__type_name` to mark a name non-unique. Losing it makes
/// `typeid(a) == typeid(b)` compare pointers where the ABI says compare
/// strings, so RTTI quietly changes meaning — which is how it was found, as
/// aborts in {fmt}'s gmock-based tests.
#[test]
fn chained_rebase_keeps_a_tag_in_the_top_byte() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    // The assembler is the only way to get a relocation whose addend sets the
    // top byte; C rejects it as a non-constant initializer.
    let asm = t.cc(
        "tagged.S",
        ".section __DATA,__data\n.globl _tagged\n.p2align 3\n_tagged:\n\
         \t.quad _target_obj + 0x8000000000000000\n",
    );
    let c = t.cc(
        "tagmain.c",
        "#include <stdint.h>\n\
         int target_obj = 7;\n\
         extern uintptr_t tagged;\n\
         int main(void){\n\
           if ((tagged >> 56) != 0x80) return 1;\n\
           if ((int*)(tagged & 0x00FFFFFFFFFFFFFFULL) != &target_obj) return 2;\n\
           return 42; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    // Chained fixups (the default) is the encoding that carries high8.
    let (exe, out) = t.link(&[&c, &asm], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        Some(42),
        "chained rebase lost the tag (1) or the address (2)"
    );
    // And the classic opcode encoding, which never had the problem — so a
    // regression in either encoder is caught.
    let (exe, out) = t.link_to(
        "tag_nc",
        &[&c, &asm],
        &["-no_fixup_chains", libs[0], libs[1], libs[2]],
    );
    assert!(
        out.status.success(),
        "bald -no_fixup_chains: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
}

/// An error about a file has to name the file. Writing the output into a
/// directory that does not exist reported only "No such file or directory
/// (os error 2)" — which reads like a missing INPUT, and cost real time to
/// diagnose when a build system had removed the output directory.
#[test]
fn output_errors_name_the_file() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let o = t.cc("oe.c", "int main(void){ return 0; }\n");
    let missing = t.path("no/such/dir/prog");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-o")
        .arg(&missing)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "linking into a missing directory should fail"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("no/such/dir/prog"),
        "the error does not name the file it could not create: {err}"
    );
    assert!(
        err.contains("output file"),
        "the error does not say it is about the OUTPUT, so it reads like a \
         missing input: {err}"
    );
}
