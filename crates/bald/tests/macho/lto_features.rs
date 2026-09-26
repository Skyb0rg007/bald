//! Mach-O backend tests: lto features.

use bald_test_support_base::fs::make_file_link;
use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// `-flto` links, and only the symbols the rest of the link needs survive.
///
/// LTO objects are PURE LLVM BITCODE — nothing in them says Mach-O — so a
/// linker dispatching on the first input's magic sends the whole link to the
/// wrong backend. bald did, and reported "cannot find -lSystem": the ELF
/// backend looking for a library that is not an ELF one.
///
/// macOS drives LTO through `libLTO.dylib`, which is a different interface
/// from the GNU linker-plugin API bald already implements for ELF. There the
/// compiler's plugin drives the linker; here the linker drives, handing over
/// every bitcode module and saying which symbols must survive.
///
/// That preserve set is the part worth testing. Too small and libLTO
/// internalises a definition the rest of the link still needs, and the link
/// fails on a symbol the bitcode plainly defined. So this mixes a bitcode
/// object with a plain one that calls into it, and checks both that the
/// program runs and that a purely-internal bitcode function is GONE — a
/// preserve set of "everything" would link fine and optimise nothing.
#[test]
fn lto_links_and_preserves_exactly_what_is_needed() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.path("ltostage");
    std::fs::create_dir_all(&stage).unwrap();
    for n in ["ld", "ld.lld"] {
        let link = stage.join(n);
        let _ = std::fs::remove_file(&link);
        make_file_link(env!("CARGO_BIN_EXE_bald"), &link).unwrap();
    }

    let lto_src = t.path("lto_lib.c");
    std::fs::write(
        &lto_src,
        "int from_lto(int x){ return x + 22; }\n\
         int lto_only(int x){ return x * 7; }\n\
         int chain(int x){ return lto_only(x); }\n",
    )
    .unwrap();
    let plain_src = t.path("lto_main.c");
    std::fs::write(
        &plain_src,
        "int from_lto(int);\nint main(void){ return from_lto(20); }\n",
    )
    .unwrap();

    let compile = |src: &Path, obj: &Path, lto: bool| -> bool {
        let mut c = Command::new("xcrun");
        c.arg("clang");
        if lto {
            c.arg("-flto");
        }
        let out = c.arg("-c").arg(src).arg("-o").arg(obj).output();
        matches!(out, Ok(o) if o.status.success())
    };
    let lto_o = t.path("lto_lib.o");
    let plain_o = t.path("lto_main.o");
    if !compile(&lto_src, &lto_o, true) || !compile(&plain_src, &plain_o, false) {
        eprintln!("skipping: this toolchain cannot produce bitcode");
        return;
    }

    // Linked through the driver, because that is what supplies -lto_library
    // and the bitcode must be compiled by its own compiler's LTO.
    let exe = t.path("lto.out");
    let out = Command::new("xcrun")
        .arg("clang")
        .arg("-flto")
        .arg(format!("-B{}", stage.display()))
        .arg(&lto_o)
        .arg(&plain_o)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "LTO link failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the LTO-linked program misbehaved"
    );

    let syms = nm(&exe);
    let class_of = |want: &str| -> Option<String> {
        syms.lines()
            .find(|l| l.split_whitespace().nth(2) == Some(want))
            .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
    };
    // Referenced from the plain object, so it had to be preserved.
    assert_eq!(
        class_of("_from_lto").as_deref(),
        Some("T"),
        "_from_lto was not preserved for the non-bitcode caller:\n{syms}"
    );
    // Reachable only from bitcode, so LTO was free to internalise it away.
    assert!(
        class_of("_lto_only").is_none(),
        "_lto_only survived; the preserve set is too broad and LTO optimised nothing:\n{syms}"
    );
}

/// A stripped function's exception table goes with it.
///
/// `__gcc_except_tab` used to be a liveness ROOT, because nothing in the
/// relocation graph reaches it: the only references come from unwind records,
/// and those deliberately do not propagate — an FDE names every function, so
/// following those edges keeps the whole program. Rooting it whole meant
/// every LSDA an input offered survived, including those of functions that
/// were dead-stripped.
///
/// The meaningful edge runs the other way: an unwind record names its
/// function AND its table, so the table is live exactly when the function is.
/// It has to be indexed from BOTH places that record it — a compact-unwind
/// entry carries the table at offset 24, but a Rust object's frames are DWARF
/// and name it in the FDE's augmentation instead. Indexing only the first
/// form dropped every LSDA in a Rust link, which is not a link error: the
/// program runs until it throws.
///
/// So this throws, twice, through frames that must still find their handlers.
#[test]
fn a_stripped_function_takes_its_exception_table_with_it() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if Command::new("clang++")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("gx.cpp");
    // Many unreachable throwers, each with a table of its own.
    let mut prog = String::from("#include <stdexcept>\n#include <string>\n");
    for i in 0..40 {
        prog.push_str(&format!(
            "std::string dead{i}(int x){{ std::string s(\"d{i}\"); if(x>0) throw std::runtime_error(s); return s; }}\n"
        ));
    }
    prog.push_str(
        "std::string live_thrower(int x){ std::string s(\"live\"); if (x>0) throw std::runtime_error(s); return s; }\n\
         int deep2(int x){ std::string keep(\"k\"); live_thrower(x); return (int)keep.size(); }\n\
         int deep1(int x){ std::string keep(\"k\"); return deep2(x) + (int)keep.size(); }\n\
         int main(){ int c = 0;\n\
           try { deep1(1); } catch (const std::runtime_error &e) { c += (std::string(e.what()) == \"live\"); }\n\
           try { deep1(1); } catch (const std::exception &) { c++; }\n\
           return c == 2 ? 42 : 1; }\n",
    );
    std::fs::write(&src, &prog).unwrap();
    let obj = t.path("gx.o");
    let cc = Command::new("clang++")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-isysroot",
            &sdk,
            "-O1",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang++: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let libs = ["-lc++", "-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let tab_size = |exe: &Path| -> u64 {
        let d = std::fs::read(exe).unwrap();
        let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    if d[p..p + 16] == *b"__gcc_except_tab" {
                        return u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap());
                    }
                }
            }
            off += csz;
        }
        0
    };

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("gx_{label}.out"), &[&obj], &args);
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(
            run.status.code(),
            Some(42),
            "{label}: a throw did not reach its handler — a live function lost its \
             exception table"
        );
        sizes.push(tab_size(&exe));
    }
    assert!(sizes[0] > 0, "no __gcc_except_tab at all");
    assert!(
        sizes[1] < sizes[0],
        "-dead_strip removed 40 throwing functions but kept their exception \
         tables ({} -> {})",
        sizes[0],
        sizes[1]
    );
}

/// `-flto=thin` links and optimises, through the same path as full LTO.
///
/// The native ThinLTO pipeline preserves cross-module references and eliminates
/// unused definitions while producing independently compiled objects.
#[test]
fn thin_lto_bitcode_links_and_optimises() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.path("thinstage");
    std::fs::create_dir_all(&stage).unwrap();
    for n in ["ld", "ld.lld"] {
        let link = stage.join(n);
        let _ = std::fs::remove_file(&link);
        make_file_link(env!("CARGO_BIN_EXE_bald"), &link).unwrap();
    }
    let write = |name: &str, body: &str| -> PathBuf {
        let p = t.path(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let thin = |src: &Path, obj: &Path| -> bool {
        let out = Command::new("xcrun")
            .args(["clang", "-flto=thin", "-c"])
            .arg(src)
            .arg("-o")
            .arg(obj)
            .output();
        matches!(out, Ok(o) if o.status.success())
    };
    let lib_o = t.path("thin_lib.o");
    let main_o = t.path("thin_main.o");
    let ok = thin(
        &write(
            "thin_lib.c",
            "int helper(int x){ return x * 3; }
int unused_thin(int x){ return x + 7; }
",
        ),
        &lib_o,
    ) && thin(
        &write(
            "thin_main.c",
            "int helper(int);
int main(void){ return helper(14); }
",
        ),
        &main_o,
    );
    if !ok {
        eprintln!("skipping: this toolchain cannot produce ThinLTO bitcode");
        return;
    }

    let exe = t.path("thin.out");
    let out = Command::new("xcrun")
        .arg("clang")
        .arg("-flto=thin")
        .arg(format!("-B{}", stage.display()))
        .arg(&lib_o)
        .arg(&main_o)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ThinLTO link failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the ThinLTO-linked program misbehaved"
    );
    // Optimisation really happened: nothing refers to this, so it is gone.
    let syms = nm(&exe);
    assert!(
        !syms.lines().any(|l| l.trim_end().ends_with("_unused_thin")),
        "ThinLTO input linked but nothing was internalised:\n{syms}"
    );
}

/// Bitcode inside a static archive links, and only what is needed is taken.
///
/// A member built with `-flto` is BITCODE, not Mach-O. bald parsed every
/// archive member as Mach-O and failed the whole link — "not a 64-bit Mach-O
/// object" — which is what any static library built with LTO does, since that
/// is the normal result of `ar` over `-flto` objects.
///
/// Selection is the interesting half. An archive member joins only when it
/// defines something the link still wants, and a bitcode member has no Mach-O
/// symbol table to decide that from; libLTO is the only thing that can say
/// what it defines. It runs to a fixpoint, because one bitcode member may
/// need another — so the test puts the needed function behind a second member
/// and leaves a third that nothing wants.
#[test]
fn bitcode_archive_members_link_and_only_the_needed_ones_are_taken() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.path("bcstage");
    std::fs::create_dir_all(&stage).unwrap();
    for n in ["ld", "ld.lld"] {
        let link = stage.join(n);
        let _ = std::fs::remove_file(&link);
        make_file_link(env!("CARGO_BIN_EXE_bald"), &link).unwrap();
    }
    let write = |name: &str, body: &str| -> PathBuf {
        let p = t.path(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let bc = |src: &Path, obj: &Path| -> bool {
        let out = Command::new("xcrun")
            .args(["clang", "-flto", "-c"])
            .arg(src)
            .arg("-o")
            .arg(obj)
            .output();
        matches!(out, Ok(o) if o.status.success())
    };

    // mid() needs deep(); unused() is wanted by nobody.
    let deep_o = t.path("bc_deep.o");
    let mid_o = t.path("bc_mid.o");
    let unused_o = t.path("bc_unused.o");
    let main_o = t.path("bc_main.o");
    let ok = bc(
        &write("bc_deep.c", "int deep(int x){ return x + 22; }\n"),
        &deep_o,
    ) && bc(
        &write(
            "bc_mid.c",
            "int deep(int);\nint mid(int x){ return deep(x); }\n",
        ),
        &mid_o,
    ) && bc(
        &write("bc_unused.c", "int unused_fn(int x){ return x * 9; }\n"),
        &unused_o,
    ) && bc(
        &write(
            "bc_main.c",
            "int mid(int);\nint main(void){ return mid(20); }\n",
        ),
        &main_o,
    );
    if !ok {
        eprintln!("skipping: this toolchain cannot produce bitcode");
        return;
    }

    let lib = t.path("libbc.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&lib)
        .args([&mid_o, &deep_o, &unused_o])
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );

    let exe = t.path("bc.out");
    let out = Command::new("xcrun")
        .arg("clang")
        .arg("-flto")
        .arg(format!("-B{}", stage.display()))
        .arg(&main_o)
        .arg(format!("-L{}", t.path("").display()))
        .arg("-lbc")
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "linking against an archive of bitcode failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the program misbehaved — a needed bitcode member may not have been taken"
    );

    // The member nothing wants must not have come along.
    let syms = nm(&exe);
    assert!(
        !syms.lines().any(|l| l.trim_end().ends_with("_unused_fn")),
        "an unreferenced bitcode member was pulled in:\n{syms}"
    );
}

/// arm64e: authenticated pointers link, sign, and run.
///
/// arm64e is arm64 with pointer authentication. A program that stores no
/// function pointer never exercises it and links either way — which is how it
/// looked supported while `ARM64_RELOC_AUTHENTICATED_POINTER` was rejected
/// outright. So this stores two: one bound from a dylib and one rebased
/// in-image, which are the two authenticated forms.
///
/// The bug that made this hard was in the chain, not the relocation. arm64e
/// walks its fixup chain in 8-byte strides where the plain 64-bit format uses
/// 4, so an 8-byte gap encoded as "2 strides" sent the reader 16 bytes on. It
/// did not fail to link: the chain walked past the real fixup and read
/// whatever followed as a pointer record, which is a crash at first use.
#[test]
fn arm64e_authenticated_pointers_link_and_run() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.path("pacstage");
    std::fs::create_dir_all(&stage).unwrap();
    for n in ["ld", "ld.lld"] {
        let link = stage.join(n);
        let _ = std::fs::remove_file(&link);
        make_file_link(env!("CARGO_BIN_EXE_bald"), &link).unwrap();
    }
    let src = t.path("pac.c");
    std::fs::write(
        &src,
        "int printf(const char *, ...);\n\
         int (*fp)(const char *, ...) = printf;\n\
         int helper(int x){ return x * 3; }\n\
         int (*hp)(int) = helper;\n\
         int main(void){ fp(\"pac %d\\n\", hp(14)); return 42; }\n",
    )
    .unwrap();
    let exe = t.path("pac.out");
    let out = Command::new("xcrun")
        .arg("clang")
        .args(["-arch", "arm64e"])
        .arg(format!("-B{}", stage.display()))
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("arm64e") && err.contains("support") {
            eprintln!("skipping: this toolchain cannot target arm64e");
            return;
        }
        panic!("arm64e link failed: {err}");
    }
    // It has to RUN: a mis-signed pointer is not a link error, it is a crash
    // the first time the pointer is used.
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the arm64e program died — stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "pac 42");

    // And both authenticated forms must be present, signed rather than plain.
    if let Ok(d) = Command::new("xcrun")
        .args(["dyld_info", "-fixups"])
        .arg(&exe)
        .output()
    {
        let s = String::from_utf8_lossy(&d.stdout);
        if d.status.success() && s.contains("fixups") {
            assert!(s.contains("auth-bind"), "no authenticated bind:\n{s}");
            assert!(s.contains("auth-rebase"), "no authenticated rebase:\n{s}");
        }
    }
}

/// `-bundle` produces an MH_BUNDLE that dlopen can load.
///
/// bald rejected the flag outright ("unknown flag: -bundle"), so the whole
/// class of loadable modules could not be linked at all — macOS plugins and,
/// notably, every Python C extension are built this way rather than as
/// dylibs.
///
/// A bundle is laid out exactly like a dylib and differs in two things: the
/// filetype, and carrying no LC_ID_DYLIB, because nothing links against it by
/// name — it is opened by path at runtime.
#[test]
fn bundle_output_loads_through_dlopen() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("bun.c", "int plugin_entry(void){ return 42; }\n");
    let (bundle, out) = t.link_to(
        "pl.bundle",
        &[&o],
        &["-bundle", "-lSystem", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let d = std::fs::read(&bundle).unwrap();
    assert_eq!(
        u32::from_le_bytes(d[12..16].try_into().unwrap()),
        0x8,
        "filetype is not MH_BUNDLE"
    );
    // No LC_ID_DYLIB (0xd).
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        assert_ne!(cmd, 0xd, "a bundle must not carry LC_ID_DYLIB");
        off += sz;
    }

    // The real test: the loader accepts it and the symbol is callable.
    let py = bald_test_support_base::python::run(
        "import ctypes,sys; sys.exit(ctypes.CDLL(sys.argv[1]).plugin_entry())",
        &[bundle.as_os_str()],
    );
    match py {
        Ok(o) if o.status.code().is_some() => assert_eq!(
            o.status.code(),
            Some(42),
            "dlopen of the bundle did not return 42: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
        _ => eprintln!("skipping the dlopen half: uv-managed Python unavailable"),
    }
}

/// -force_load / -all_load pull every archive member, and an archive listed
/// first still routes to the Mach-O backend.
///
/// Three separate faults met here. `-force_load` and `-all_load` were
/// rejected outright ("unknown flag"), and even once parsed the Mach-O path
/// never consulted the flag — it ran its reachability fixpoint regardless, so
/// the options would have been SILENT no-ops. That matters beyond size: it is
/// how Objective-C categories in a static library get linked at all, and a
/// missing category fails at runtime with no diagnostic.
///
/// Reaching them also exposed a bug of its own: format detection stopped at
/// the first input file, and an archive's `!<arch>` magic is the same on
/// every platform, so a Mach-O link whose first input was a static library
/// was handed to the ELF backend and failed with "cannot find -lSystem".
/// `-force_load libfoo.a` puts an archive first by construction.
#[test]
fn whole_archive_flags_pull_every_member() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let used = t.cc("wa_used.c", "int used(void){ return 40; }\n");
    // Nothing references this member, so only a whole-archive flag pulls it.
    let extra = t.cc("wa_extra.c", "int never_referenced(void){ return 7; }\n");
    let archive = t.path("libwa.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .args([&used, &extra])
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );
    let m = t.cc(
        "wa_main.c",
        "int used(void);\nint main(void){ return used() + 2; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let pulled = |exe: &Path| -> bool {
        nm(exe)
            .lines()
            .any(|l| l.trim_end().ends_with(" _never_referenced"))
    };

    // Baseline: the unreferenced member stays out.
    let args: Vec<&str> = libs.to_vec();
    let (plain, out) = t.link_to("wa_plain.out", &[&m, &archive], &args);
    assert!(
        out.status.success(),
        "plain: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&plain).output().unwrap().status.code(),
        Some(42)
    );
    assert!(
        !pulled(&plain),
        "the plain link should not pull an unreferenced member"
    );

    // -all_load pulls it.
    let args: Vec<&str> = ["-all_load"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (all, out) = t.link_to("wa_all.out", &[&m, &archive], &args);
    assert!(
        out.status.success(),
        "-all_load: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&all).output().unwrap().status.code(), Some(42));
    assert!(pulled(&all), "-all_load did not pull every member");

    // -force_load names the archive, which also places it FIRST on the line —
    // the case that used to route the link to the ELF backend.
    let arch_str = archive.display().to_string();
    let args: Vec<&str> = ["-force_load", &arch_str]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (forced, out) = t.link_to("wa_force.out", &[&m], &args);
    assert!(
        out.status.success(),
        "-force_load: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&forced).output().unwrap().status.code(),
        Some(42)
    );
    assert!(pulled(&forced), "-force_load did not pull every member");
}

/// `-map` must not be read as the ELF `-m <emulation>` flag.
///
/// The `-m<emulation>` prefix rule swallowed it, so asking for a link map
/// failed the link with "unsupported emulation ap" — an error with no visible
/// connection to what was asked for. bald writes no map yet; what it must do
/// is consume the argument and link.
#[test]
fn map_flag_is_not_parsed_as_an_emulation() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("mapf.c", "int _start(void){ return 0; }\n");
    let mp = t.path("out.map");
    let mp_s = mp.display().to_string();
    let (_exe, out) = t.link(&[&o], &["-map", &mp_s, "-static"]);
    assert!(
        out.status.success(),
        "-map broke the link: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `-ObjC` pulls archive members carrying Objective-C metadata.
///
/// A category adds methods to a class that already exists, so NOTHING refers
/// to its member by symbol and ordinary archive extraction leaves it out. The
/// program links cleanly and then dies at runtime on an unrecognised
/// selector. `-ObjC` is how every Xcode project solves this, and bald
/// accepted the flag and ignored it — the same silent no-op as -force_load,
/// but on the option people actually reach for.
///
/// The member is recognised by SECTION (`__objc_*`, `__cfstring`) rather than
/// by symbol, because having no referenced symbol is precisely the problem.
#[test]
fn objc_flag_pulls_category_members_from_an_archive() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let objc = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "arm64-apple-macos11",
                "-isysroot",
                &sdk,
                "-fobjc-arc",
                "-O1",
                "-c",
            ])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
    let cat = objc(
        "oc_cat.m",
        "#import <Foundation/Foundation.h>\n\
         @interface NSString (Shout)\n- (NSString *)shout;\n@end\n\
         @implementation NSString (Shout)\n\
         - (NSString *)shout { return [self uppercaseString]; }\n@end\n",
    );
    let archive = t.path("libcat.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&cat)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );
    let m = objc(
        "oc_main.m",
        "#import <Foundation/Foundation.h>\n\
         @interface NSString (Shout)\n- (NSString *)shout;\n@end\n\
         int main(void){ @autoreleasepool {\n\
           if (![[@\"ok\" shout] isEqualToString:@\"OK\"]) return 1;\n\
         } return 42; }\n",
    );
    let libs = [
        "-framework",
        "Foundation",
        "-lobjc",
        "-lSystem",
        "-L",
        &format!("{sdk}/usr/lib"),
        "-syslibroot",
        &sdk,
    ];
    let args: Vec<&str> = ["-ObjC"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("oc.out", &[&m, &archive], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    // Without -ObjC taking effect this aborts on an unrecognised selector,
    // exactly as ld64 does when the flag is omitted.
    assert_eq!(
        run.status.code(),
        Some(42),
        "-ObjC did not pull the category member: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// `-x` omits local symbols; without it they stay.
///
/// Part of an audit of the flags bald "accepts and ignores". Most of that
/// list is genuinely cosmetic — `-no_deduplicate` asks for behaviour bald
/// already has — but `-x` changes
/// the output and was being dropped: on one link ld64 emitted 4 symbols where
/// bald emitted 6. It matters more since bald started emitting local symbols
/// at all, which it did not use to.
///
/// `-X` stays a no-op deliberately: it discards the compiler's TEMPORARY
/// locals, and bald never emits those — `L`/`l`-prefixed names are filtered
/// where the table is built.
#[test]
fn discard_all_omits_local_symbols() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "dl.c",
        "static int helper(int x){ return x*3; }\n\
         static const int tbl[4] = {1,2,3,4};\n\
         int pub_fn(int x){ return helper(x) + tbl[x & 3]; }\n\
         int main(void){ return pub_fn(2) + 33; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let count_locals = |exe: &Path| -> usize {
        let out = llvm_tool("llvm-nm").arg("-a").arg(exe).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| {
                let mut it = l.split_whitespace();
                let addr = it.next().unwrap_or("");
                let kind = it.next().unwrap_or("");
                !addr.is_empty()
                    && addr.chars().all(|c| c.is_ascii_hexdigit())
                    && kind.chars().all(|c| c.is_ascii_lowercase())
            })
            .count()
    };
    let (plain, out) = t.link_to("dl_plain.out", &[&o], &libs);
    assert!(
        out.status.success(),
        "plain: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let args: Vec<&str> = ["-x"].iter().copied().chain(libs.iter().copied()).collect();
    let (stripped, out) = t.link_to("dl_x.out", &[&o], &args);
    assert!(
        out.status.success(),
        "-x: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Both must still run, and produce the same answer.
    let a = Command::new(&plain).output().unwrap().status.code();
    let b = Command::new(&stripped).output().unwrap().status.code();
    assert_eq!(a, Some(42), "the plain link misbehaved");
    assert_eq!(b, a, "-x changed what the program does");

    assert!(
        count_locals(&plain) > 0,
        "expected local symbols without -x"
    );
    assert_eq!(
        count_locals(&stripped),
        0,
        "-x left local symbols in the table"
    );
}

/// Every flag bald "accepts and ignores" must actually be inert.
///
/// bald errors on any flag it does not know, so this list is an explicit
/// opt-in: these are the ones a compiler driver passes that genuinely do not
/// change what the linker produces. That is the right shape — without it no
/// `cc`-driven link works at all — but the entries were judgement calls, and
/// five of them turned out to be wrong across this branch (-rpath,
/// -force_load, -all_load, -ObjC, -x, -dead_strip). Each linked cleanly and
/// produced a program that was wrong at runtime.
///
/// So the claim is checked rather than asserted, with ld64 as the oracle: if
/// adding the flag changes what LD64 produces, it is not inert, and bald
/// silently dropping it is a divergence. Anything genuinely inert changes
/// nothing for either linker.
#[test]
fn ignored_flags_are_actually_inert() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if Command::new("ld64.lld")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: ld64.lld unavailable — inertness NOT checked");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "inert.c",
        "static int helper(int x){ return x*3; }\n\
         int pub_fn(int x){ return helper(x); }\n\
         int main(void){ return pub_fn(14); }\n",
    );

    // The flags bald accepts and discards, each with the reason it is
    // believed inert. A flag that takes an argument is written with it.
    let claimed_inert: &[&[&str]] = &[
        &["-no_deduplicate"],                // bald does not deduplicate anyway
        &["-dynamic"],                       // the default bald already produces
        &["-no_dead_strip_inits_and_terms"], // bald roots initialisers always
        &["-search_paths_first"],            // already bald's -l search order
        &["-X"],                             // temporary locals bald never emits
    ];

    // Fingerprint of what ld64 produced: how the program behaves, plus the
    // shape of the symbol table. Raw bytes are too strict (timestamps, UUID).
    let fingerprint = |extra: &[&str], tag: &str| -> Option<(Option<i32>, usize)> {
        let out = t.path(&format!("inert_{tag}"));
        let mut argv: Vec<String> = vec![
            "-arch".into(),
            "arm64".into(),
            "-platform_version".into(),
            "macos".into(),
            "11.0".into(),
            "11.0".into(),
            "-syslibroot".into(),
            sdk.clone(),
            "-o".into(),
            out.display().to_string(),
            o.display().to_string(),
            "-lSystem".into(),
            "-L".into(),
            format!("{sdk}/usr/lib"),
        ];
        argv.extend(extra.iter().map(|s| s.to_string()));
        let r = Command::new("ld64.lld").args(&argv).output().unwrap();
        if !r.status.success() {
            return None; // ld64 does not take this spelling; nothing to compare
        }
        let run = Command::new(&out).output().ok()?;
        Some((run.status.code(), nm(&out).lines().count()))
    };

    let Some(base) = fingerprint(&[], "base") else {
        eprintln!("skipping: the baseline ld64 link failed");
        return;
    };
    assert_eq!(base.0, Some(42), "the baseline program should return 42");

    for (i, flags) in claimed_inert.iter().enumerate() {
        let Some(got) = fingerprint(flags, &format!("f{i}")) else {
            continue; // ld64 rejected the spelling; not evidence either way
        };
        assert_eq!(
            got, base,
            "{:?} is on bald's accept-and-ignore list, but it CHANGES what ld64 \
             produces (exit/symbol-count {:?} vs baseline {:?}). Either bald must \
             implement it or the claim that it is inert is wrong.",
            flags, got, base
        );
    }
}

/// A `weak_import` symbol may be missing at runtime without the image
/// failing to load.
///
/// bald marked no import weak — the field existed and was hardcoded false —
/// so dyld treated every import as required. A program built against a
/// library that later loses the symbol then does not start at all, where it
/// should load, see a null address, and take its fallback path. That is the
/// entire mechanism behind availability checks on macOS.
///
/// Tested by removing the symbol, which is the only way to observe it: with
/// the symbol present a weak import and a strong one behave identically.
#[test]
fn weak_import_tolerates_a_missing_symbol() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let full = t.cc(
        "wi_full.c",
        "int maybe_gone(void){ return 5; }\nint always_here(void){ return 37; }\n",
    );
    let slim = t.cc("wi_slim.c", "int always_here(void){ return 37; }\n");
    let m = t.cc(
        "wi_main.c",
        "extern int maybe_gone(void) __attribute__((weak_import));\n\
         extern int always_here(void);\n\
         int main(void){\n\
           int t = always_here();\n\
           if (&maybe_gone) t += maybe_gone();\n\
           return t; }\n",
    );
    let libs = [
        "-lSystem",
        "-L",
        &format!("{sdk}/usr/lib"),
        "-syslibroot",
        &sdk,
    ];

    // The dylib keeps ONE install name across both builds, so the executable
    // linked against the full one loads the slim one unchanged.
    let build_dylib = |obj: &Path, tag: &str| -> PathBuf {
        let args: Vec<&str> = ["-dylib", "-install_name", "@rpath/libwi.dylib"]
            .iter()
            .copied()
            .chain(libs.iter().copied())
            .collect();
        let (p, out) = t.link_to(&format!("libwi_{tag}.dylib"), &[obj], &args);
        assert!(
            out.status.success(),
            "dylib {tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        p
    };
    let full_dylib = build_dylib(&full, "full");
    let slim_dylib = build_dylib(&slim, "slim");

    let exe_args: Vec<&str> = ["-rpath", "@executable_path"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("wi.out", &[&m, &full_dylib], &exe_args);
    assert!(
        out.status.success(),
        "exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // dyld resolves @rpath/libwi.dylib next to the executable.
    let beside = exe.parent().unwrap().join("libwi.dylib");
    std::fs::copy(&full_dylib, &beside).unwrap();
    let run = Command::new(&exe).output().expect("must run");
    assert_eq!(run.status.code(), Some(42), "with the symbol present");

    // Same executable, a library that no longer defines it.
    std::fs::copy(&slim_dylib, &beside).unwrap();
    let run = Command::new(&exe).output().expect("must still run");
    assert_eq!(
        run.status.code(),
        Some(37),
        "the symbol is gone: dyld should bind null and the fallback should run, \
         not refuse to load the image ({})",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// `-weak_library` / `-weak_framework`: the whole dependency may be absent.
///
/// The per-symbol version (`weak_import`) is not enough on its own. A
/// framework that does not exist on an older system is missing ENTIRELY, and
/// dyld refuses to load an image whose LC_LOAD_DYLIB names a file it cannot
/// find. LC_LOAD_WEAK_DYLIB is what makes that survivable, with every symbol
/// from the library binding to zero.
///
/// bald rejected `-weak_library` outright and quietly treated
/// `-weak_framework` as a plain `-framework`, so neither half worked.
#[test]
fn weak_library_tolerates_a_missing_dylib() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("wl_lib.c", "int opt_fn(void){ return 5; }\n");
    let m = t.cc(
        "wl_main.c",
        "extern int opt_fn(void) __attribute__((weak_import));\n\
         int main(void){ return &opt_fn ? opt_fn() + 37 : 37; }\n",
    );
    let libs = [
        "-lSystem",
        "-L",
        &format!("{sdk}/usr/lib"),
        "-syslibroot",
        &sdk,
    ];
    let dargs: Vec<&str> = ["-dylib", "-install_name", "@rpath/libwl.dylib"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (dylib, out) = t.link_to("libwl.dylib", &[&o], &dargs);
    assert!(
        out.status.success(),
        "dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dstr = dylib.display().to_string();
    let eargs: Vec<&str> = ["-weak_library", &dstr, "-rpath", "@executable_path"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("wl.out", &[&m], &eargs);
    assert!(
        out.status.success(),
        "exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The command must be the WEAK one, or dyld will insist on the file.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let (mut off, mut weak) = (32usize, 0);
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == (0x18 | 0x8000_0000) {
            weak += 1;
        }
        off += sz;
    }
    assert_eq!(weak, 1, "expected one LC_LOAD_WEAK_DYLIB");

    // The dylib is already beside the executable — both were linked into the
    // same directory — so there is nothing to copy. (Copying it onto itself
    // truncates the file, which reads exactly like the bug under test.)
    assert_eq!(
        Command::new(&exe).output().unwrap().status.code(),
        Some(42),
        "with the dylib"
    );

    // The point of the exercise: take it away entirely.
    let hidden = t.path("libwl.dylib.hidden");
    std::fs::rename(&dylib, &hidden).unwrap();
    let run = Command::new(&exe).output().expect("must still run");
    assert_eq!(
        run.status.code(),
        Some(37),
        "with the dylib GONE dyld should bind null and the fallback should run: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// A thread-local defined in another image must be usable.
///
/// bald filled a `__thread_ptrs` slot only when the variable was defined in
/// THIS image. An imported thread-local matched neither the globals nor the
/// object-local table, so its slot stayed zero — and the code's own comment
/// spells out the consequence: "dyld loads it, calls through it, and the
/// process dies on the first access to that variable". It did: the program
/// segfaulted.
///
/// The slot needs a BIND, not a rebase: there is no address in this image to
/// write, and dyld resolves it to the descriptor in the defining image (whose
/// export is flagged per-thread). The indirect-symbol entry names the import
/// too, rather than claiming INDIRECT_SYMBOL_LOCAL.
///
/// ld64 refuses this link outright when the dylib does not advertise the
/// symbol as thread-local, which is how the fault was localised to bald's
/// EXECUTABLE rather than its dylib — both linkers' dylibs flag it correctly.
#[test]
fn thread_local_imported_from_a_dylib_works() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let lib = t.cc(
        "tls_lib.c",
        "_Thread_local int lib_tls = 7;\n\
         _Thread_local int lib_bss_tls;\n\
         int lib_get(void){ return lib_tls; }\n\
         void lib_set(int v){ lib_tls = v; lib_bss_tls = v * 2; }\n\
         int lib_get_bss(void){ return lib_bss_tls; }\n",
    );
    // Both an initialised (__thread_data) and a zero (__thread_bss)
    // thread-local, read and written from a second thread, so a slot that
    // resolved to the wrong descriptor shows up as a wrong value rather than
    // only as a crash.
    let m = t.cc(
        "tls_main.c",
        // pthread declared by hand: `t.cc` compiles with an explicit
        // -target and no -isysroot, so the SDK headers are not on the
        // include path. pthread_t is a pointer on macOS.
        "typedef void *pthread_t_;\n\
         extern int pthread_create(pthread_t_ *, void *, void *(*)(void *), void *);\n\
         extern int pthread_join(pthread_t_, void **);\n\
         extern _Thread_local int lib_tls;\n\
         extern int lib_get(void); extern void lib_set(int); extern int lib_get_bss(void);\n\
         _Thread_local int exe_tls = 3;\n\
         static void *worker(void *p){\n\
           (void)p;\n\
           if (lib_tls != 7) return (void*)1;\n\
           lib_set(20);\n\
           if (lib_get() != 20 || lib_get_bss() != 40) return (void*)2;\n\
           if (exe_tls != 3) return (void*)3;\n\
           return (void*)0; }\n\
         int main(void){\n\
           if (lib_tls != 7) return 1;\n\
           lib_set(11);\n\
           if (lib_get() != 11) return 2;\n\
           pthread_t_ th; void *r;\n\
           pthread_create(&th, 0, worker, 0); pthread_join(th, &r);\n\
           if (r) return 10 + (int)(long)r;\n\
           if (lib_tls != 11 || lib_get_bss() != 22) return 4;\n\
           return 42; }\n",
    );
    let libs = [
        "-lSystem",
        "-L",
        &format!("{sdk}/usr/lib"),
        "-syslibroot",
        &sdk,
    ];
    let dargs: Vec<&str> = ["-dylib", "-install_name", "@rpath/libtls.dylib"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (dylib, out) = t.link_to("libtls.dylib", &[&lib], &dargs);
    assert!(
        out.status.success(),
        "dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let eargs: Vec<&str> = ["-rpath", "@executable_path"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("tls.out", &[&m, &dylib], &eargs);
    assert!(
        out.status.success(),
        "exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "an imported thread-local misbehaved (1-4 = wrong value on the main \
         thread, 11-13 = wrong on the worker): {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// An extern UNSIGNED relocation must keep the addend held in its field.
///
/// Mach-O stores relocation addends IMPLICITLY, in the bytes being patched.
/// bald handled that for section-based relocations and assumed extern ones
/// always had an addend of zero, so `&symbol + N` through an extern reference
/// linked as `&symbol`.
///
/// The consequence found in the wild was Swift: class metadata stores its
/// rodata pointer as `rodata + 2`, the low bit being
/// SWIFT_CLASS_IS_SWIFT_MASK — the flag saying "this is a Swift class".
/// Losing the +2 left every Swift class looking like a plain Objective-C one,
/// so `type(of:)` reported the mangled ObjC name (`_TtC1r6Widget` rather than
/// `Widget`) and every dynamic cast to a protocol returned nil. Nothing
/// warned; the metadata was otherwise perfectly formed.
///
/// This checks the arithmetic directly, so it fails for any addend rather
/// than only the value Swift happens to use.
#[test]
fn extern_unsigned_relocation_keeps_its_addend() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // `target` is a global in another TU, so the reference is EXTERN, and the
    // pointers carry non-zero addends — including a tagged one, which is the
    // shape Swift's metadata uses.
    let a = t.cc("ad_a.c", "long target[4] = {10, 20, 30, 40};\n");
    let b = t.cc(
        "ad_b.c",
        "extern long target[4];\n\
         long *p_plain = target;\n\
         long *p_two   = (long *)((char *)target + 2);\n\
         long *p_far   = (long *)((char *)target + 24);\n\
         int main(void){\n\
           if ((char *)p_two - (char *)p_plain != 2) return 1;\n\
           if ((char *)p_far - (char *)p_plain != 24) return 2;\n\
           if (*p_plain != 10) return 3;\n\
           if (*p_far != 40) return 4;\n\
           return 42; }\n",
    );
    let (exe, out) = t.link(&[&a, &b], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "an extern UNSIGNED relocation lost its addend (1 = the +2 tag, \
         2 = the +24 offset, 3/4 = the base pointer itself is wrong)"
    );
}

/// A chained bind's inline addend has only eight unsigned bits. Anything
/// outside 0..=255 must move to the import table, and because that addend is
/// attached to the import record, one symbol used with +300 and -8 needs two
/// distinct records. Keeping one record per symbol truncated those pointers
/// to +44 and +248 respectively; dyld loaded the image cleanly, but every
/// consumer saw the wrong address.
#[test]
fn chained_imports_preserve_wide_and_negative_addends() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let library = t.cc("wide-lib.c", "char target[1024] = { 7 };\n");
    let libdir = format!("{sdk}/usr/lib");
    let (dylib, link) = t.link_to(
        "libwide.dylib",
        &[&library],
        &[
            "-dylib",
            "-install_name",
            "@rpath/libwide.dylib",
            "-lSystem",
            "-L",
            &libdir,
        ],
    );
    assert!(
        link.status.success(),
        "bald dylib: {}",
        String::from_utf8_lossy(&link.stderr)
    );

    let main = t.cc(
        "wide-main.c",
        "extern char target[];\n\
         char *p0 = target;\n\
         char *p_small = target + 24;\n\
         char *p_wide = target + 300;\n\
         char *p_negative = target - 8;\n\
         int main(void) {\n\
           if (p_small - p0 != 24) return 1;\n\
           if (p_wide - p0 != 300) return 2;\n\
           if (p_negative - p0 != -8) return 3;\n\
           if (*p0 != 7) return 4;\n\
           return 42;\n\
         }\n",
    );
    let rpath = t.dir.path().display().to_string();
    let common = ["-rpath", &rpath, "-lSystem", "-L", &libdir];
    let (exe, link) = t.link_to("wide", &[&main, &dylib], &common);
    assert!(
        link.status.success(),
        "bald executable: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        Some(42),
        "chained import addend was truncated"
    );
    let fixups = fixups_text(&exe);
    assert!(
        fixups.contains("_target + 0x12C") && fixups.contains("_target + 0xFFFFFFFFFFFFFFF8"),
        "wide import addends are not represented in the fixup table:\n{fixups}"
    );

    let no_chains: Vec<&str> = std::iter::once("-no_fixup_chains")
        .chain(common.iter().copied())
        .collect();
    let (exe, link) = t.link_to("wide-classic", &[&main, &dylib], &no_chains);
    assert!(
        link.status.success(),
        "bald -no_fixup_chains: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
}

#[test]
fn thinlto_cache_and_retained_objects_support_incremental_debug_builds() {
    use bald_test_support_base::lto::cache_snapshot;
    if !can_execute_macho() {
        return;
    }
    for mixed in [false, true] {
        let t = Md::new();
        let run = |c: &mut Command| {
            let out = c.output().unwrap();
            assert!(out.status.success(), "{out:?}");
            out
        };
        let compile = |name: &str, code: &str| {
            let src = t.path(&format!("{name}.c"));
            let obj = t.path(&format!("{name}.o"));
            std::fs::write(&src, code).unwrap();
            run(Command::new("xcrun")
                .args([
                    "clang",
                    if mixed && name == "changing" {
                        "-flto"
                    } else {
                        "-flto=thin"
                    },
                    "-O2",
                    "-g",
                    "-c",
                ])
                .arg(src)
                .arg("-o")
                .arg(&obj));
            obj
        };
        let root = compile(
            "root",
            "int changing(void), stable(void); int main(void) { return changing() + stable(); }",
        );
        let changing = compile(
            "changing",
            "int from_thin(void); __attribute__((noinline)) int changing(void) { return from_thin() + 1; }",
        );
        let stable = compile(
            "stable",
            "int from_thin(void) { return 20; } __attribute__((noinline)) int stable(void) { return 20; }",
        );
        let clang = run(Command::new("xcrun").args(["-f", "clang"]));
        let clang = String::from_utf8(clang.stdout).unwrap();
        let library = Path::new(clang.trim())
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("lib/libLTO.dylib");
        let sdk = run(Command::new("xcrun").arg("--show-sdk-path"));
        let sdk = String::from_utf8(sdk.stdout).unwrap();
        let cache = t.path("thin-cache");
        let retained = t.path("native-objects");
        let exe = t.path("app");
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald"));
        c.args(["--no-fork", "-arch", "arm64", "-syslibroot"])
            .arg(sdk.trim())
            .arg("-lSystem")
            .arg("-lto_library")
            .arg(library)
            .arg("-cache_path_lto")
            .arg(&cache)
            .arg("-object_path_lto")
            .arg(&retained)
            .arg("-o")
            .arg(&exe)
            .args([&root, &changing, &stable])
            .env("BALD_CACHE", "0");
        run(c.arg("--threads=1"));
        assert_eq!(Command::new(&exe).status().unwrap().code(), Some(41));
        let cold = cache_snapshot(&cache);
        assert_eq!(cold.len(), if mixed { 2 } else { 3 });
        assert_eq!(std::fs::read_dir(&retained).unwrap().count(), 3);
        let first = std::fs::read(&exe).unwrap();
        std::fs::remove_dir_all(&retained).unwrap();
        run(c.arg("--threads=4"));
        assert_eq!(cache_snapshot(&cache), cold);
        assert_eq!(std::fs::read(&exe).unwrap(), first);
        assert_eq!(std::fs::read_dir(&retained).unwrap().count(), 3);
        run(Command::new("dsymutil")
            .arg(&exe)
            .arg("-o")
            .arg(t.path("app.dSYM")));
        compile(
            "changing",
            "int from_thin(void); __attribute__((noinline)) int changing(void) { return from_thin() + 2; }",
        );
        run(&mut c);
        assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
        let edited = std::fs::read(&exe).unwrap();
        let warm = cache_snapshot(&cache);
        if mixed {
            assert_eq!(
                warm, cold,
                "editing full-LTO code must reuse the ThinLTO objects"
            );
        } else {
            assert!(warm.len() > cold.len() && warm.len() < cold.len() * 2);
        }
        assert!(cold.iter().any(|(key, old)| warm.get(key) == Some(old)));
        std::fs::remove_dir_all(&cache).unwrap();
        run(&mut c);
        assert_eq!(std::fs::read(&exe).unwrap(), edited);
        // Every retained object participates in the output transaction.
        for i in 0..3 {
            std::fs::write(retained.join(format!("{i}.o")), b"previous object").unwrap();
        }
        let failed = c
            .args(["-sectcreate", "__TEXT", "__probe"])
            .arg(t.path("missing-section-data"))
            .output()
            .unwrap();
        assert!(!failed.status.success(), "{failed:?}");
        for i in 0..3 {
            assert_eq!(
                std::fs::read(retained.join(format!("{i}.o"))).unwrap(),
                b"previous object"
            );
        }
    }
}

#[test]
fn mixed_lto_weak_definitions_follow_native_link_order() {
    if !can_execute_macho() {
        return;
    }
    let t = Md::new();
    let stage = t.path("linker");
    std::fs::create_dir(&stage).unwrap();
    for name in ["ld", "ld.lld"] {
        make_file_link(env!("CARGO_BIN_EXE_bald"), stage.join(name)).unwrap();
    }
    let run = |c: &mut Command| {
        let out = c.output().unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    let compile = |name: &str, body: &str, mode: &str| {
        let src = t.path(&format!("{name}.c"));
        let obj = t.path(&format!("{name}.o"));
        std::fs::write(&src, body).unwrap();
        run(Command::new("xcrun")
            .args(["clang", mode, "-O2", "-c"])
            .arg(src)
            .arg("-o")
            .arg(&obj));
        obj
    };
    let main = compile(
        "main",
        "int a(void),b(void),c(void); int main(void){return a()+b()+c();}",
        "-fno-lto",
    );
    for strong in [false, true] {
        let mut inputs = Vec::new();
        let mut native = Vec::new();
        for (name, mode, value) in [
            ("a", "-flto=thin", 7),
            ("b", "-flto", 11),
            ("c", "-flto", 42),
        ] {
            let weak = if strong && name == "c" {
                ""
            } else {
                "__attribute__((weak))"
            };
            let source = format!(
                "{weak} int choose(void){{return {value};}} int {name}(void){{return choose();}}"
            );
            inputs.push(compile(name, &source, mode));
            native.push(compile(&format!("{name}_native"), &source, "-fno-lto"));
        }
        for order in [[0, 1, 2], [1, 0, 2], [2, 0, 1]] {
            let exe = t.path("mixed");
            run(Command::new("xcrun")
                .args(["clang", "-flto=thin", "-Wl,-mllvm,-O1"])
                .arg(format!("-B{}", stage.display()))
                .arg(&main)
                .args(order.map(|i| &inputs[i]))
                .arg("-o")
                .arg(&exe));
            let reference = t.path("reference");
            run(Command::new("xcrun")
                .arg("clang")
                .arg(&main)
                .args(order.map(|i| &native[i]))
                .arg("-o")
                .arg(&reference));
            assert_eq!(
                Command::new(&exe).status().unwrap().code(),
                Command::new(&reference).status().unwrap().code(),
                "strong={strong}, order={order:?}"
            );
        }
    }
}

#[test]
fn lto_backend_options_change_macho_codegen() {
    if !can_execute_macho() {
        return;
    }
    let t = Md::new();
    let sdk = Command::new("xcrun")
        .arg("--show-sdk-path")
        .output()
        .unwrap();
    assert!(sdk.status.success(), "{sdk:?}");
    let sdk = String::from_utf8(sdk.stdout).unwrap();
    let source = t.path("code.c");
    std::fs::write(
        &source,
        "int value(int x){return x+1;} int main(void){return value(41);}",
    )
    .unwrap();
    for mode in ["-flto", "-flto=thin"] {
        let object = t.path("code.o");
        let out = Command::new("xcrun")
            .args(["clang", mode, "-O0", "-Xclang", "-disable-O0-optnone", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let mut sizes = Vec::new();
        for level in ["-lto-O0", "-lto-O3"] {
            let (image, out) = t.link(
                &[&object],
                &[
                    "-arch",
                    "arm64",
                    "-syslibroot",
                    sdk.trim(),
                    "-lSystem",
                    level,
                ],
            );
            assert!(out.status.success(), "{out:?}");
            let executed = Command::new(&image).output().unwrap();
            assert_eq!(
                executed.status.code(),
                Some(42),
                "{mode} {level}: {executed:?}"
            );
            let out = llvm_tool("llvm-objdump")
                .args(["-d"])
                .arg(&image)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            sizes.push(out.stdout);
        }
        assert_ne!(
            sizes[0], sizes[1],
            "{mode}: LLVM optimization level was ignored"
        );
    }
}

#[test]
fn lto_archives_supply_executable_entry_points_only_when_needed() {
    if !can_execute_macho() {
        eprintln!("skipping: requires a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else { return };
    for mode in ["full", "thin"] {
        for entry in ["main", "start", "_start"] {
            let t = Md::new();
            let compile = |name: &str, source: &str| {
                let src = t.path(&format!("{name}.c"));
                let obj = t.path(&format!("{name}.o"));
                std::fs::write(&src, source).unwrap();
                let out = Command::new("xcrun")
                    .args(["clang", "-O1", "-c"])
                    .arg(format!("-flto={mode}"))
                    .arg(&src)
                    .arg("-o")
                    .arg(&obj)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{out:?}");
                obj
            };
            let symbol = entry.trim_start_matches('_');
            let root = compile(
                "entry",
                &format!("int helper(void); int {symbol}(void){{return helper();}}"),
            );
            let helper = compile("helper", "int helper(void){return 42;}");
            let dead = compile(
                "dead",
                "int missing(void); int unused(void){return missing();}",
            );
            let competing = compile(
                "competing",
                &format!("int missing(void); int {symbol}(void){{return missing();}}"),
            );
            let archive = t.path("entry.a");
            let ar = Command::new("xcrun")
                .args(["ar", "rcs"])
                .arg(&archive)
                // The dependency precedes the entry, requiring another pass.
                .args([&dead, &helper, &root, &competing])
                .output()
                .unwrap();
            assert!(ar.status.success(), "{ar:?}");
            let mut flags = vec![
                "--no-fork",
                "-arch",
                "arm64",
                "-syslibroot",
                &sdk,
                "-lSystem",
            ];
            if entry != "main" {
                flags.extend(["-e", entry]);
            }
            let (exe, out) = t.link_to("entry", &[&archive], &flags);
            assert!(out.status.success(), "{mode}/{entry}: {out:?}");
            assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
            assert!(!nm(&exe).lines().any(|line| line.ends_with(" _unused")));

            // A definition supplied directly must also keep archive entries lazy.
            let direct_source = format!("int {symbol}(void){{return 17;}}");
            let direct_native = t.cc("direct_native.c", &direct_source);
            let direct_bitcode = compile("direct_bitcode", &direct_source);
            for (name, direct) in [
                ("direct_native", &direct_native),
                ("direct_bitcode", &direct_bitcode),
            ] {
                let (exe, out) = t.link_to(name, &[direct, &archive], &flags);
                assert!(out.status.success(), "{mode}/{entry}/{direct:?}: {out:?}");
                assert_eq!(Command::new(&exe).status().unwrap().code(), Some(17));
                assert!(!nm(&exe).lines().any(|line| line.ends_with(" _helper")));
            }

            // Non-executable outputs must not extract the entry or its helper.
            let native = t.cc("native.c", "int library_export(void){return 7;}");
            for kind in ["-dylib", "-bundle", "-r"] {
                let (output, out) = t.link_to(
                    &format!("library{kind}"),
                    &[&native, &archive],
                    &["--no-fork", "-arch", "arm64", "-e", entry, kind],
                );
                assert!(out.status.success(), "{mode}/{entry}/{kind}: {out:?}");
                let symbols = nm(&output);
                for unwanted in [
                    format!(" _{symbol}"),
                    " _helper".to_owned(),
                    " _unused".to_owned(),
                ] {
                    assert!(
                        !symbols.lines().any(|line| line.ends_with(&unwanted)),
                        "{mode}/{entry}/{kind}: unexpectedly extracted {unwanted}"
                    );
                }
            }
        }
    }
}

#[test]
fn lto_archive_metadata_keeps_dylib_exports_and_lazy_members() {
    if !can_execute_macho() {
        eprintln!("skipping: requires a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else { return };
    for (root_mode, member_mode) in [
        ("full", "full"),
        ("thin", "thin"),
        ("full", "thin"),
        ("thin", "full"),
    ] {
        let t = Md::new();
        let compile = |name: &str, source: &str, mode: &str| {
            let src = t.path(&format!("{name}.c"));
            let obj = t.path(&format!("{name}.o"));
            std::fs::write(&src, source).unwrap();
            let out = Command::new("xcrun")
                .args(["clang", "-O1", "-c"])
                .arg(format!("-flto={mode}"))
                .arg(&src)
                .arg("-o")
                .arg(&obj)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            obj
        };
        let root = compile(
            "root",
            "int helper(void); int result(void){return helper();} int library_only(void){return 23;}",
            root_mode,
        );
        let helper = compile(
            "helper",
            "int tail(void); int helper(void){return tail();} int archive_only(void){return 19;}",
            member_mode,
        );
        let tail = compile("tail", "int tail(void){return 42;}", member_mode);
        let dead = compile(
            "dead",
            "int missing(void); int unused(void){return missing();}",
            member_mode,
        );
        let archive = t.path("members.a");
        let ar = Command::new("xcrun")
            .args(["ar", "rcs"])
            .arg(&archive)
            .args([&dead, &tail, &helper])
            .output()
            .unwrap();
        assert!(ar.status.success(), "{ar:?}");
        let dylib = t.path("libmetadata.dylib");
        let mut link = Command::new(env!("CARGO_BIN_EXE_bald"));
        link.args([
            "--no-fork",
            "--stats",
            "-arch",
            "arm64",
            "-dylib",
            "-install_name",
        ])
        .arg(&dylib)
        .args(["-syslibroot", &sdk, "-lSystem", "-o"])
        .arg(&dylib)
        .args([&root, &archive])
        .env("BALD_CACHE", t.path("cache"));
        let out = link.output().unwrap();
        assert!(out.status.success(), "{root_mode}/{member_mode}: {out:?}");
        let warm = link.output().unwrap();
        assert!(
            warm.status.success() && String::from_utf8_lossy(&warm.stderr).contains("null-link"),
            "{warm:?}"
        );
        assert!(!nm(&dylib).lines().any(|line| line.ends_with(" _unused")));
        // These two exports had no references during the library link. One
        // belongs to a lazily extracted member, whose metadata moved with it.
        let main = t.cc("consumer.c", "int result(void),library_only(void),archive_only(void); int main(void){return result()+library_only()+archive_only();}");
        let (exe, out) = t.link_to(
            "consumer",
            &[&main, &dylib],
            &["--no-fork", "-syslibroot", &sdk, "-lSystem"],
        );
        assert!(out.status.success(), "{out:?}");
        assert_eq!(Command::new(exe).status().unwrap().code(), Some(84));
    }
}
