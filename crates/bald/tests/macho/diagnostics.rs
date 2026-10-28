//! Mach-O backend tests: diagnostics.

use bald_test_support_base::elf_core::output_ok;
use bald_test_support_macho::macho::{
    ARM64, Md, assert_success, exit_code, have_arm64_clang, have_tools, llvm_tool, native_sdk, nm,
    nm_with,
};
use std::{path::Path, process::Command};

/// `-demangle` changes C++ spellings in diagnostics, not the stored names.
/// Undefined references are reported while applying relocations, duplicates
/// during symbol resolution (including under `-r`).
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

    let (_, raw) = t.link_to("missing-raw.out", &[&missing], &["-static", "-e", "_main"]);
    assert!(!raw.status.success(), "an undefined C++ symbol linked");
    let raw = String::from_utf8_lossy(&raw.stderr);
    assert!(
        raw.contains("__Z7missingi") && !raw.contains("missing(int)"),
        "raw diagnostic did not retain the Mach-O symbol spelling:\n{raw}"
    );

    let (_, readable) = t.link_to(
        "missing-readable.out",
        &[&missing],
        &["-demangle", "-static", "-e", "_main"],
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
        ("final", &["-demangle", "-static", "-e", "_main"][..]),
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

/// The debug map names the source (DWARF 5 records it as `DW_FORM_strx*`)
/// and an absolute object path, so dsymutil works from any directory.
#[test]
fn debug_map_names_the_source_and_an_absolute_object_path() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let obj = t.path("srcname.o");
    std::fs::write(
        t.path("srcname.c"),
        "int srcname_fn(int x){ return x + 1; }\nint main(void){ return srcname_fn(6); }\n",
    )
    .unwrap();
    // -gdwarf-5 for DW_FORM_strx, and a relative input path so DW_AT_name is
    // the bare file name and only DW_AT_comp_dir says where it lives.
    output_ok(
        Command::new("clang")
            .args([
                "-target",
                ARM64,
                "-gdwarf-5",
                "-O0",
                "-c",
                "srcname.c",
                "-o",
                "srcname.o",
            ])
            .current_dir(t.dir.path()),
        "clang",
    );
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

    for (what, args) in [("-r", vec!["-r"]), ("executable", sdk.libs().to_vec())] {
        // Run from the temp directory naming the object relatively, as a
        // build system does; an absolute argument would pass trivially.
        let name = format!("dm_{}.out", what.trim_start_matches('-'));
        let out = bald_test_support_macho::macho::link_command()
            .args(["-o", &name])
            .args(&args)
            .arg("srcname.o")
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        assert_success(&out, &format!("bald {what}"));
        let text = nm_with(&["-a", "-p"], &t.path(&name));
        assert!(
            text.lines()
                .any(|l| l.contains(" SO ") && l.trim_end().ends_with("srcname.c")),
            "{what}: debug map names no source file (DW_FORM_strx unresolved?):\n{text}"
        );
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

    // dsymutil, run from elsewhere, follows the map back to the object.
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
    assert_success(&ds, "dsymutil");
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

/// `-map`, `-S` and `-t` do what ld64 does with them.
#[test]
fn map_init_strip_and_trace_are_honoured() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "flags.c",
        "int fl_helper(int x){ return x*3; }\nint main(void){ return fl_helper(2)+1; }\n",
    );

    // -map: a link map naming the inputs, sections and symbol sizes.
    let map = t.path("out.map");
    t.link_ok(&[&o], &sdk.with(&["-map", map.to_str().unwrap()]));
    let text = std::fs::read_to_string(&map).expect("-map wrote no file");
    for want in [
        "# Object files:",
        "# Sections:",
        "# Symbols:",
        "__TEXT\t__text",
    ] {
        assert!(text.contains(want), "map is missing {want:?}:\n{text}");
    }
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

    // -S: no debug map, and the image still runs.
    let dbg_o = t.cc_with(
        "flagsg.c",
        "int g_fn(int x){ return x+1; }\nint main(void){ return g_fn(5); }\n",
        &["-g", "-O0"],
    );
    let stabs = |p: &Path| {
        nm_with(&["-a", "-p"], p)
            .lines()
            .filter(|l| l.contains(" - "))
            .count()
    };
    let plain = t.link_to_ok("dbg_plain", &[&dbg_o], &sdk.libs());
    assert!(
        stabs(&plain) > 0,
        "the -g link carries no debug map, so -S proves nothing"
    );
    let stripped = t.link_to_ok("dbg_stripped", &[&dbg_o], &sdk.with(&["-S"]));
    assert_eq!(stabs(&stripped), 0, "-S left the debug map in place");
    assert_eq!(exit_code(&stripped), Some(6), "-S broke the image");

    // -t: name each input as it is read.
    let (_, out) = t.link(&[&o], &sdk.with(&["-t"]));
    assert_success(&out, "bald -t");
    let listed = String::from_utf8_lossy(&out.stdout);
    assert!(
        listed.contains("flags.o"),
        "-t named no input files: {listed:?}"
    );
}

/// `-init` names a function dyld runs when the image loads; checked by
/// loading it.
#[test]
fn init_flag_runs_the_named_function_at_load() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let lib = t.cc(
        "initlib.c",
        "static int ran = 0;\nvoid my_init(void){ ran = 1; }\nint get_ran(void){ return ran; }\n",
    );
    let dylib = t.link_to_ok(
        "libinit.dylib",
        &[&lib],
        &sdk.with(&["-dylib", "-init", "_my_init"]),
    );

    // dlopen it and ask whether the initialiser ran.
    let host = t.host_exe(
        "inithost.c",
        "#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c, char**v){ void *h = dlopen(v[1], RTLD_NOW);\n\
           if(!h){ fprintf(stderr, \"dlopen: %s\\n\", dlerror()); return 2; }\n\
           int (*g)(void) = (int(*)(void))dlsym(h, \"get_ran\");\n\
           return g ? g() : 3; }\n",
        &[],
    );
    let run = Command::new(&host).arg(&dylib).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(1),
        "the -init function did not run at load (2 = dlopen failed, 3 = no get_ran, \
         0 = loaded but the initialiser never fired): {}",
        String::from_utf8_lossy(&run.stderr)
    );

    // A name nothing defines is a command-line mistake, as in ld64.
    let (_, out) = t.link_to(
        "bad.dylib",
        &[&lib],
        &sdk.with(&["-dylib", "-init", "_nope"]),
    );
    assert!(!out.status.success(), "-init accepted an undefined symbol");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("_nope"),
        "unhelpful error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `-init` is a liveness root for `-dead_strip`.
#[test]
fn dead_strip_keeps_the_init_function() {
    let Some(sdk) = native_sdk() else {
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
    let archive = t.archive("libdeadinit.a", &[&init_object]);
    let exe = t.link_ok(
        &[&main_object, &archive],
        &sdk.with(&["-dead_strip", "-init", "_dead_init"]),
    );
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "-dead_strip removed or failed to run the -init function"
    );
}

/// `-why_load` names the symbol that pulled each archive member in,
/// including members pulled by other members.
#[test]
fn why_load_names_the_symbol_that_pulled_each_member() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    // main wants _mid, whose member wants _deep; nothing wants _idle.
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
    let archive = t.archive("libwl.a", &[&deep, &mid, &idle]);

    let (_, out) = t.link(&[&main_o, &archive], &["-why_load", "-r"]);
    assert_success(&out, "bald -why_load");
    let text = String::from_utf8_lossy(&out.stdout);

    assert!(
        text.contains("'_wl_mid' caused load of") && text.contains("wl_mid.o"),
        "-why_load did not report the member main needed:\n{text}"
    );
    assert!(
        text.contains("'_wl_deep' caused load of") && text.contains("wl_deep.o"),
        "-why_load did not report the member pulled in by another member:\n{text}"
    );
    assert!(
        !text.contains("wl_idle.o"),
        "-why_load reported a member that nothing pulled in:\n{text}"
    );
}

/// A reference an eager object already satisfies must not pull a
/// conflicting definition out of an archive.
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
    let archive = t.archive("libed.a", &[&duplicate]);

    let (_, out) = t.link(&[&main_o, &eager, &archive], &["-why_load", "-r"]);
    assert_success(&out, "bald pulled a duplicate definition");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("ed_duplicate.o"),
        "-why_load reports an archive member whose symbol was already defined"
    );
}

/// `main` in a static library is a root even though no relocation names it,
/// as with gtest_main.
#[test]
fn entry_symbol_pulls_its_archive_member() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let m = t.cc(
        "em_main.c",
        "int em_worker(void);\nint main(void){ return em_worker(); }\n",
    );
    let w = t.cc("em_worker.c", "int em_worker(void){ return 42; }\n");
    let archive = t.archive("libem.a", &[&m]);
    assert!(
        !nm(&w).contains("_main"),
        "the object must not reference _main, or this proves nothing"
    );

    let exe = t.link_ok(&[&w, &archive], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(42));
}

/// A rebased pointer keeps a tag in its top byte (chained fixups store it in
/// `high8`); libc++ marks non-unique type names this way.
#[test]
fn chained_rebase_keeps_a_tag_in_the_top_byte() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // C rejects this initializer, so it is written in assembly.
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
    let exe = t.link_ok(&[&c, &asm], &sdk.libs());
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "chained rebase lost the tag (1) or the address (2)"
    );
    // And the classic opcode encoding.
    let exe = t.link_to_ok("tag_nc", &[&c, &asm], &sdk.with(&["-no_fixup_chains"]));
    assert_eq!(exit_code(&exe), Some(42));
}

/// An error about the output names the output file.
#[test]
fn output_errors_name_the_file() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let o = t.cc("oe.c", "int main(void){ return 0; }\n");
    let missing = t.path("no/such/dir/prog");
    let out = bald_test_support_macho::macho::link_command()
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

/// ld64's `-map FILE` and `-demangle` are not lld-link's `/MAP` and
/// `/DEMANGLE`, whatever the PE front end takes with a dash: together they
/// write the Mach-O map and render C++ names in diagnostics.
#[test]
fn ld64_map_and_demangle_reach_the_macho_link() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let program = t.cc(
        "mapped.cpp",
        "int helper(int x){ return x + 1; }\nint main(){ return helper(41); }\n",
    );
    let map = t.path("mapped.map");
    let map_arg = map.display().to_string();
    let (_, output) = t.link_to(
        "mapped.out",
        &[&program],
        &["-map", &map_arg, "-demangle", "-static", "-e", "_main"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&map).expect("-map wrote no map");
    assert!(text.contains("# Path:"), "not a Mach-O map:\n{text}");

    let missing = t.cc(
        "missing-mapped.cpp",
        "int missing(int);\nint main(){ return missing(42); }\n",
    );
    let (_, output) = t.link_to(
        "missing-mapped.out",
        &[&missing],
        &["-map", &map_arg, "-demangle", "-static", "-e", "_main"],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "an undefined C++ symbol linked");
    assert!(
        error.contains("missing(int)") && !error.contains("cannot read input"),
        "-map/-demangle did not reach the Mach-O link:\n{error}"
    );
}

/// A load or store's PAGEOFF12 immediate counts access units, so a target
/// between units cannot be encoded: an error, as in lld, not a truncation.
#[test]
fn misaligned_scaled_pageoff12_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let source = |addend: u32| {
        format!(
            ".section __TEXT,__text,regular,pure_instructions\n\
             .globl _main\n_main:\n adrp x1, _v@PAGE\n\
             ldr x0, [x1, _v@PAGEOFF+{addend}]\n ret\n\
             .section __DATA,__data\n.p2align 3\n.globl _v\n_v: .quad 1, 2\n\
             .subsections_via_symbols\n"
        )
    };
    let aligned = t.cc("aligned.s", &source(8));
    t.link_to_ok("aligned.out", &[&aligned], &["-static", "-e", "_main"]);
    let misaligned = t.cc("misaligned.s", &source(3));
    let (_, output) = t.link_to(
        "misaligned.out",
        &[&misaligned],
        &["-static", "-e", "_main"],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("is not 8-byte aligned"),
        "a misaligned 64-bit PAGEOFF12 load linked:\n{error}"
    );
}

/// A chained rebase holds a 36-bit image offset and a top-byte tag; a
/// pointer below the image or beyond 64 GiB of it does not fit, and was
/// truncated.
#[test]
fn chained_rebase_target_out_of_range_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    for (name, pointer) in [
        ("below", "_f - 0x200000000"),
        ("beyond", "_f + 0x1000000000"),
    ] {
        let o = t.cc(
            &format!("{name}.s"),
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 .globl _f\n_f: ret\n.section __DATA,__data\n.quad {pointer}\n"
            ),
        );
        let (_, output) = t.link_to(
            &format!("lib{name}.dylib"),
            &[&o],
            &["-dylib", "-platform_version", "macos", "13", "13"],
        );
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains("does not fit"),
            "{name}: an out-of-range chained rebase linked:\n{error}"
        );
    }
}

/// Classic rebase and bind opcodes name a segment in a 4-bit immediate: a
/// pointer in the seventeenth segment or later cannot be described, and
/// OR-ing its index in corrupted the opcode. Chained fixups have no such
/// limit.
#[test]
fn classic_fixups_beyond_segment_fifteen_are_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let mut source =
        String::from(".section __TEXT,__text,regular,pure_instructions\n.globl _f\n_f: ret\n");
    for segment in 1..=16 {
        source.push_str(&format!(".section __SEG{segment},__d\n.quad _f\n"));
    }
    let o = t.cc("segments.s", &source);
    let classic = ["-dylib", "-platform_version", "macos", "11", "11"];
    let (_, output) = t.link_to("libclassic.dylib", &[&o], &classic);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("segments 0 to 15"),
        "a rebase in segment 16 linked with classic opcodes:\n{error}"
    );
    t.link_to_ok(
        "libchained.dylib",
        &[&o],
        &["-dylib", "-platform_version", "macos", "13", "13"],
    );
}

/// x86-64 names a `.cfi_personality` label that has no symbol by section
/// in a GOT relocation, whose field does not say where in the section it
/// points. lld rejects it; resolving it directly put the personality
/// function, not a pointer to it, where the unwinder reads a pointer.
#[test]
fn section_based_got_relocation_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let o = t.cc_for(
        "x86_64-apple-macos11",
        "personality.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         Lpersonality: retq\n\
         .globl _f\n_f:\n .cfi_startproc\n .cfi_personality 155, Lpersonality\n\
         pushq %rbp\n .cfi_def_cfa_offset 16\n .cfi_offset %rbp, -16\n\
         movq %rsp, %rbp\n .cfi_def_cfa_register %rbp\n\
         .cfi_escape 0x10, 0x03, 0x01, 0x30\n popq %rbp\n retq\n .cfi_endproc\n\
         .subsections_via_symbols\n",
    );
    let (_, output) = t.link_to(
        "personality.out",
        &[&o],
        &["-static", "-e", "_f", "-arch", "x86_64"],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("GOT relocation must be extern"),
        "a section-based GOT relocation linked:\n{error}"
    );
}

/// A section-based relocation into `__cstring` must point inside it: with
/// the section's address moved past the string, ld64.lld refuses the
/// object, where resolving it wrapped to an address before the section.
/// x86-64 names a local label's section, both from a pointer and from
/// `leaq`.
#[test]
fn section_based_literal_relocation_outside_the_section_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    for (kind, code, data) in [
        ("unsigned", "retq", "_p: .quad L_str"),
        ("signed", "leaq L_str(%rip), %rax\n retq", "_p: .quad 0"),
    ] {
        let o = t.cc_for(
            "x86_64-apple-macos11",
            &format!("cs-{kind}.s"),
            &format!(
                ".section __TEXT,__text\n.globl _main\n_main: {code}\n\
                 .section __TEXT,__cstring,cstring_literals\n.asciz \"pad\"\n\
                 L_str: .asciz \"hi\"\n.data\n.globl _p\n{data}\n"
            ),
        );
        let flags = ["-static", "-e", "_main", "-arch", "x86_64"];
        t.link_to_ok(&format!("cs-{kind}.out"), &[&o], &flags);
        // section_64: the address follows the two 16-byte names.
        let mut bytes = std::fs::read(&o).unwrap();
        let header = (bytes.windows(10))
            .position(|name| name == b"__cstring\0")
            .expect("no __cstring header");
        let addr = u64::from_le_bytes(bytes[header + 32..header + 40].try_into().unwrap());
        bytes[header + 32..header + 40].copy_from_slice(&(addr + 0x100).to_le_bytes());
        let bad = t.path(&format!("cs-bad-{kind}.o"));
        std::fs::write(&bad, bytes).unwrap();
        let (_, output) = t.link_to(&format!("cs-bad-{kind}.out"), &[&bad], &flags);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && error.contains("(__cstring): offset is outside the section"),
            "{kind}: a relocation before __cstring linked:\n{error}"
        );
    }
}

/// The `to` end of a SUBTRACTOR pair names `__cstring` by section, the field
/// holding its in-object address: one at or past the section's end, or
/// before it, names no string, and ld64.lld refuses it as for a lone
/// relocation. arm64 has the same pair, so the x86-64 object is retargeted
/// (its SUBTRACTOR type renumbered) to cover that path too.
#[test]
fn subtractor_pair_literal_target_outside_the_section_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let o = t.cc_for(
        "x86_64-apple-macos11",
        "cs-sub.s",
        ".section __TEXT,__text\n.globl _main\n_main: retq\n\
         .section __TEXT,__cstring,cstring_literals\n.asciz \"pad\"\n\
         L_str: .asciz \"hi\"\n.data\n_p: .quad L_str - _p\n",
    );
    let original = std::fs::read(&o).unwrap();
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    // section_64: the offset and the relocations follow the two names,
    // address, size and alignment.
    let header = (original.windows(7))
        .position(|name| name == b"__data\0")
        .expect("no __data header");
    let field = word(&original, header + 48) as usize;
    let (relocs, count) = (
        word(&original, header + 56) as usize,
        word(&original, header + 60),
    );
    // __cstring follows the one-byte retq: "pad" at 1, L_str at 5, size 7.
    for (arch, cpu) in [("x86_64", None), ("arm64", Some(0x0100_000c_u32))] {
        for (delta, ok) in [
            (0, true),
            (2, true),
            (-4, true),
            (3, false),
            (100, false),
            (-5, false),
        ] {
            let mut bytes = original.clone();
            let value = i64::from_le_bytes(bytes[field..field + 8].try_into().unwrap()) + delta;
            bytes[field..field + 8].copy_from_slice(&value.to_le_bytes());
            if let Some(cpu) = cpu {
                bytes[4..12].copy_from_slice(&[cpu.to_le_bytes(), [0; 4]].concat());
                for k in 0..count as usize {
                    let at = relocs + 8 * k + 4;
                    let info = word(&bytes, at);
                    // X86_64_RELOC_SUBTRACTOR (5) is ARM64_RELOC_SUBTRACTOR (1).
                    if info >> 28 == 5 {
                        bytes[at..at + 4]
                            .copy_from_slice(&(info & 0x0fff_ffff | 1 << 28).to_le_bytes());
                    }
                }
            }
            let name = format!("cs-sub-{arch}-{delta}");
            let input = t.path(&format!("{name}.o"));
            std::fs::write(&input, bytes).unwrap();
            let flags = ["-static", "-e", "_main", "-arch", arch];
            let (_, output) = t.link_to(&format!("{name}.out"), &[&input], &flags);
            let error = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), ok, "{arch} {delta}:\n{error}");
            assert!(
                ok || error.contains("(__cstring): offset is outside the section"),
                "{error}"
            );
        }
    }
}

/// A 4-byte absolute field takes what fits 32 bits, signed on arm64 and
/// unsigned on x86-64, as lld checks; anything else was truncated. Its
/// addend is signed, so a small negative one still fits.
#[test]
fn absolute_32_bit_field_out_of_range_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    // The absolute symbols are defined apart, or the assembler folds them.
    let far = |arch: &str, target: &str| {
        t.cc_for(
            target,
            &format!("far-{arch}.s"),
            ".globl _abs\n_abs = 0x1234\n.globl _far\n_far = 0x100000040\n",
        )
    };
    let source = |main: &str, field: &str| {
        format!(
            ".section __TEXT,__text,regular,pure_instructions\n\
             .globl _main\n_main: {main}\n\
             .section __DATA,__data\n.globl _q\n_q: .long {field}\n\
             .subsections_via_symbols\n"
        )
    };
    let fits = t.cc("fits.s", &source("ret", "_abs - 0x2000"));
    let out = t.link_to_ok(
        "fits.out",
        &[&fits, &far("arm64", ARM64)],
        &["-static", "-e", "_main"],
    );
    let image = std::fs::read(&out).unwrap();
    let q = bald_test_support_macho::image::section(&image, "__data").expect("no __data");
    assert_eq!(
        &image[q.file_offset as usize..][..4],
        &(0x1234i32 - 0x2000).to_le_bytes(),
        "_abs - 0x2000 is not stored in place"
    );
    for (index, (arch, target, main, field)) in [
        ("arm64", ARM64, "ret", "_far"),
        ("arm64", ARM64, "ret", "_main"),
        ("x86_64", "x86_64-apple-macos11", "retq", "_main"),
        ("x86_64", "x86_64-apple-macos11", "retq", "_far"),
    ]
    .into_iter()
    .enumerate()
    {
        let o = t.cc_for(target, &format!("{arch}-{index}.s"), &source(main, field));
        let far = far(arch, target);
        let (_, output) = t.link_to(
            &format!("{arch}-{index}.out"),
            &[&o, &far],
            &["-static", "-e", "_main", "-arch", arch],
        );
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains("is out of range"),
            "{arch}: .long {field} linked:\n{error}"
        );
    }
}

/// Executables have a nonzero image base: a positive address below it must
/// not be clamped to offset zero and rewritten as a pointer to the header.
#[test]
fn executable_chained_rebases_below_the_image_base_are_rejected() {
    if !have_tools() {
        return;
    }
    let sdk = bald_test_support_macho::macho::Sdk::stand_in();
    for arch in ["arm64", "x86_64"] {
        let t = Md::new();
        for bias in ["0x80000000", "0x100000000"] {
            let object = t.cc_for(
                &format!("{arch}-apple-macos13"),
                "below.s",
                &format!(
                    ".section __TEXT,__text,regular,pure_instructions\n\
                     .globl _main\n_main: ret\n\
                     .section __DATA,__data\n.p2align 3\n.quad _main - {bias}\n"
                ),
            );
            let flags = sdk.with(&[
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "13",
                "13",
                "-fixup_chains",
            ]);
            let path = t.path("below.out");
            std::fs::write(&path, b"existing output").unwrap();
            let (_, output) = t.link_to("below.out", &[&object], &flags);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("does not fit"),
                "{arch}: {bias}: {stderr}"
            );
            assert_eq!(std::fs::read(path).unwrap(), b"existing output");
            // Classic rebases retain the actual pointer and can represent it.
            let classic = sdk.with(&[
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "13",
                "13",
                "-no_fixup_chains",
            ]);
            t.link_to_ok("classic.out", &[&object], &classic);
        }
    }
}

/// A thread-local neither defined nor imported is undefined, as in ld64 and
/// ld64.lld: its `__thread_ptrs` slot would stay null.
#[test]
fn undefined_thread_local_is_an_error() {
    if !have_tools() {
        eprintln!("skipping: arm64 Mach-O tools unavailable");
        return;
    }
    let t = Md::new();
    let sdk = bald_test_support_macho::macho::Sdk::stand_in();
    for arch in ["arm64", "x86_64"] {
        let object = t.cc_for(
            &format!("{arch}-apple-macos13"),
            &format!("tlv-{arch}.c"),
            "extern __thread int x;\nint main(void){ return x; }\n",
        );
        let flags = sdk.with(&["-arch", arch, "-platform_version", "macos", "13", "13"]);
        let (_, output) = t.link_to("tlv.out", &[&object], &flags);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("undefined symbol _x"),
            "{arch}: {stderr}"
        );
        // A name the link may leave to dyld is bound instead.
        let mut lookup = flags.clone();
        lookup.extend(["-U", "_x"]);
        t.link_to_ok("tlv-lookup.out", &[&object], &lookup);
    }
}

/// A compact-unwind personality neither defined nor imported is undefined,
/// as in ld64 and ld64.lld; dropping it leaves the LSDA without its routine.
#[test]
fn undefined_compact_unwind_personality_is_an_error() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let sdk = bald_test_support_macho::macho::Sdk::stand_in();
    let object = t.cxx_with(
        "personality.cpp",
        "struct D { ~D(); };\nvoid g();\n\
         int f() { D d; try { g(); } catch (int) { return 1; } return 0; }\n",
        &["-O0"],
    );
    let mut flags = sdk.with(&["-dylib", "-platform_version", "macos", "13", "13"]);
    for name in [
        "__Z1gv",
        "__ZN1DD1Ev",
        "___cxa_begin_catch",
        "___cxa_end_catch",
        "__Unwind_Resume",
        "__ZTIi",
    ] {
        flags.extend(["-U", name]);
    }
    let (_, output) = t.link_to("personality.dylib", &[&object], &flags);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("undefined symbol ___gxx_personality_v0"),
        "{stderr}"
    );
    flags.extend(["-U", "___gxx_personality_v0"]);
    t.link_to_ok("personality-lookup.dylib", &[&object], &flags);
}
