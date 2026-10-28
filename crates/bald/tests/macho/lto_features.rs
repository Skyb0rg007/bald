//! Mach-O backend tests: lto features.

use bald_test_support_macho::image::{
    LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB, le32, load_commands, section_size,
};
use bald_test_support_macho::macho::{
    Md, Sdk, assert_success, can_execute_macho, exit_code, fixups_text, have_clangxx, have_tools,
    ld64, llvm_tool, native_sdk, nm, nm_has, nm_with, run, sdk_path,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[test]
fn apple_bitcode_reports_missing_compatible_backend_without_aborting() {
    let t = Md::new();
    let bitcode = t.path("apple.bc");
    std::fs::write(
        &bitcode,
        include_bytes!("../../../bald-llvm-irsymtab/tests/fixtures/apple-arm64-probe-stack.bc"),
    )
    .unwrap();
    // Hide xcrun even on a Mac with Xcode. This exercises backend absence
    // on every host without depending on its installed compiler versions.
    let output = bald_test_support_macho::macho::link_command()
        .args(["--no-fork", "-static", "-e", "_main", "-arch", "arm64"])
        .arg(&bitcode)
        .arg("-o")
        .arg(t.path("out"))
        .env("PATH", t.dir.path())
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("Apple bitcode requires a compatible Apple libLTO"),
        "{output:?}"
    );
}

/// Write `src` to `name` and compile it with `xcrun clang flags -c`; None when
/// this toolchain cannot (e.g. produce bitcode).
fn xcrun_cc(t: &Md, flags: &[&str], name: &str, src: &str) -> Option<PathBuf> {
    let source = t.path(name);
    std::fs::write(&source, src).unwrap();
    let object = source.with_extension("o");
    let out = Command::new("xcrun")
        .arg("clang")
        .args(flags)
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output();
    matches!(out, Ok(o) if o.status.success()).then_some(object)
}

/// `-lSystem -L <sdk>/usr/lib -syslibroot <sdk>`.
fn sysroot_libs(sdk: &Sdk) -> Vec<&str> {
    [&sdk.libs()[..], &["-syslibroot", sdk.path.as_str()]].concat()
}

/// `-flto` links, and only the symbols the rest of the link needs survive.
///
/// LTO objects are pure bitcode, so format dispatch must not send them to
/// the ELF backend, and the preserve set handed to libLTO must keep what a
/// plain object calls while letting a bitcode-only function go.
#[test]
fn lto_links_and_preserves_exactly_what_is_needed() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.linker_stage("ltostage");
    let lto_o = xcrun_cc(
        &t,
        &["-flto"],
        "lto_lib.c",
        "int from_lto(int x){ return x + 22; }\n\
         int lto_only(int x){ return x * 7; }\n\
         int chain(int x){ return lto_only(x); }\n",
    );
    let plain_o = lto_o.as_ref().and_then(|_| {
        xcrun_cc(
            &t,
            &[],
            "lto_main.c",
            "int from_lto(int);\nint main(void){ return from_lto(20); }\n",
        )
    });
    let (Some(lto_o), Some(plain_o)) = (lto_o, plain_o) else {
        eprintln!("skipping: this toolchain cannot produce bitcode");
        return;
    };

    // Through the driver, which supplies -lto_library.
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
    assert_success(&out, "LTO link failed");
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "the LTO-linked program misbehaved"
    );

    let syms = nm(&exe);
    let class_of = |want: &str| -> Option<String> {
        syms.lines()
            .find(|l| l.split_whitespace().nth(2) == Some(want))
            .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
    };
    assert_eq!(
        class_of("_from_lto").as_deref(),
        Some("T"),
        "_from_lto was not preserved for the non-bitcode caller:\n{syms}"
    );
    assert!(
        class_of("_lto_only").is_none(),
        "_lto_only survived; the preserve set is too broad and LTO optimised nothing:\n{syms}"
    );
}

/// A stripped function's exception table goes with it: the table is live
/// exactly when an unwind record (compact unwind or FDE) of a live function
/// names it. This throws through frames that must still find their handlers.
#[test]
fn a_stripped_function_takes_its_exception_table_with_it() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if !have_clangxx() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let Some(sdk) = Sdk::find() else {
        return;
    };
    let t = Md::new();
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
    let obj = t.cxx_with("gx.cpp", &prog, &["-isysroot", &sdk.path, "-O1"]);

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let exe = t.link_to_ok(
            &format!("gx_{label}.out"),
            &[&obj],
            &sdk.with(&[&extra[..], &["-lc++"]].concat()),
        );
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "{label}: a throw did not reach its handler — a live function lost its \
             exception table"
        );
        sizes.push(section_size(&exe, "__gcc_except_tab"));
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
#[test]
fn thin_lto_bitcode_links_and_optimises() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.linker_stage("thinstage");
    let thin = |name: &str, src: &str| xcrun_cc(&t, &["-flto=thin"], name, src);
    let lib_o = thin(
        "thin_lib.c",
        "int helper(int x){ return x * 3; }\nint unused_thin(int x){ return x + 7; }\n",
    );
    let main_o = lib_o.as_ref().and_then(|_| {
        thin(
            "thin_main.c",
            "int helper(int);\nint main(void){ return helper(14); }\n",
        )
    });
    let (Some(lib_o), Some(main_o)) = (lib_o, main_o) else {
        eprintln!("skipping: this toolchain cannot produce ThinLTO bitcode");
        return;
    };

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
    assert_success(&out, "ThinLTO link failed");
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "the ThinLTO-linked program misbehaved"
    );
    assert!(
        !nm_has(&exe, "_unused_thin"),
        "ThinLTO input linked but nothing was internalised:\n{}",
        nm(&exe)
    );
}

/// Bitcode archive members link, and only those needed are taken: libLTO is
/// the only thing that can say what a bitcode member defines, and one member
/// may need another.
#[test]
fn bitcode_archive_members_link_and_only_the_needed_ones_are_taken() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.linker_stage("bcstage");
    let bc = |name: &str, src: &str| xcrun_cc(&t, &["-flto"], name, src);

    // mid() needs deep(); unused() is wanted by nobody.
    let objects = (|| {
        Some([
            bc("bc_deep.c", "int deep(int x){ return x + 22; }\n")?,
            bc(
                "bc_mid.c",
                "int deep(int);\nint mid(int x){ return deep(x); }\n",
            )?,
            bc("bc_unused.c", "int unused_fn(int x){ return x * 9; }\n")?,
            bc(
                "bc_main.c",
                "int mid(int);\nint main(void){ return mid(20); }\n",
            )?,
        ])
    })();
    let Some([deep_o, mid_o, unused_o, main_o]) = objects else {
        eprintln!("skipping: this toolchain cannot produce bitcode");
        return;
    };
    t.archive("libbc.a", &[&mid_o, &deep_o, &unused_o]);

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
    assert_success(&out, "linking against an archive of bitcode failed");
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "the program misbehaved — a needed bitcode member may not have been taken"
    );
    assert!(
        !nm_has(&exe, "_unused_fn"),
        "an unreferenced bitcode member was pulled in:\n{}",
        nm(&exe)
    );
}

/// arm64e: authenticated pointers (one bound from a dylib, one rebased
/// in-image) link, sign and run; arm64e chains stride 8 bytes, not 4.
#[test]
fn arm64e_authenticated_pointers_link_and_run() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.linker_stage("pacstage");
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
    // A mis-signed pointer is a crash at first use, not a link error.
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(42),
        "the arm64e program died — stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "pac 42");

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

/// `-bundle` produces an MH_BUNDLE, with no LC_ID_DYLIB, that dlopen loads.
#[test]
fn bundle_output_loads_through_dlopen() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("bun.c", "int plugin_entry(void){ return 42; }\n");
    let bundle = t.link_to_ok("pl.bundle", &[&o], &sdk.with(&["-bundle"]));

    let d = std::fs::read(&bundle).unwrap();
    assert_eq!(le32(&d, 12), 0x8, "filetype is not MH_BUNDLE");
    for c in load_commands(&d) {
        assert_ne!(c.cmd, LC_ID_DYLIB, "a bundle must not carry LC_ID_DYLIB");
    }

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

/// `-force_load` / `-all_load` pull every archive member, and a link whose
/// first input is an archive still routes to the Mach-O backend.
#[test]
fn whole_archive_flags_pull_every_member() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let used = t.cc("wa_used.c", "int used(void){ return 40; }\n");
    // Nothing references this member, so only a whole-archive flag pulls it.
    let extra = t.cc("wa_extra.c", "int never_referenced(void){ return 7; }\n");
    let archive = t.archive("libwa.a", &[&used, &extra]);
    let m = t.cc(
        "wa_main.c",
        "int used(void);\nint main(void){ return used() + 2; }\n",
    );
    let pulled = |exe: &Path| nm_has(exe, " _never_referenced");

    let plain = t.link_to_ok("wa_plain.out", &[&m, &archive], &sdk.libs());
    assert_eq!(exit_code(&plain), Some(42));
    assert!(
        !pulled(&plain),
        "the plain link should not pull an unreferenced member"
    );

    let all = t.link_to_ok("wa_all.out", &[&m, &archive], &sdk.with(&["-all_load"]));
    assert_eq!(exit_code(&all), Some(42));
    assert!(pulled(&all), "-all_load did not pull every member");

    // -force_load also puts the archive FIRST on the line.
    let arch_str = archive.display().to_string();
    let forced = t.link_to_ok(
        "wa_force.out",
        &[&m],
        &sdk.with(&["-force_load", &arch_str]),
    );
    assert_eq!(exit_code(&forced), Some(42));
    assert!(pulled(&forced), "-force_load did not pull every member");
}

/// `-map` is not the ELF `-m <emulation>` flag.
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
    t.link_ok(&[&o], &["-map", &mp_s, "-static", "-e", "__start"]);
}

/// `-ObjC` pulls archive members carrying Objective-C metadata, recognised by
/// section since a category has no referenced symbol.
#[test]
fn objc_flag_pulls_category_members_from_an_archive() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let objc = |name: &str, src: &str| {
        t.cc_with(name, src, &["-isysroot", &sdk.path, "-fobjc-arc", "-O1"])
    };
    let cat = objc(
        "oc_cat.m",
        "#import <Foundation/Foundation.h>\n\
         @interface NSString (Shout)\n- (NSString *)shout;\n@end\n\
         @implementation NSString (Shout)\n\
         - (NSString *)shout { return [self uppercaseString]; }\n@end\n",
    );
    let archive = t.archive("libcat.a", &[&cat]);
    let m = objc(
        "oc_main.m",
        "#import <Foundation/Foundation.h>\n\
         @interface NSString (Shout)\n- (NSString *)shout;\n@end\n\
         int main(void){ @autoreleasepool {\n\
           if (![[@\"ok\" shout] isEqualToString:@\"OK\"]) return 1;\n\
         } return 42; }\n",
    );
    let exe = t.link_to_ok(
        "oc.out",
        &[&m, &archive],
        &[
            &["-ObjC", "-framework", "Foundation", "-lobjc"][..],
            &sysroot_libs(&sdk),
        ]
        .concat(),
    );
    // Without -ObjC this aborts on an unrecognised selector.
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(42),
        "-ObjC did not pull the category member: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// `-x` omits local symbols; without it they stay.
#[test]
fn discard_all_omits_local_symbols() {
    let Some(sdk) = native_sdk() else {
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
    let count_locals = |exe: &Path| -> usize {
        nm_with(&["-a"], exe)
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
    let plain = t.link_to_ok("dl_plain.out", &[&o], &sdk.libs());
    let stripped = t.link_to_ok("dl_x.out", &[&o], &sdk.with(&["-x"]));

    let a = exit_code(&plain);
    assert_eq!(a, Some(42), "the plain link misbehaved");
    assert_eq!(exit_code(&stripped), a, "-x changed what the program does");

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

/// Every flag bald accepts and ignores must be inert, with ld64 as the
/// oracle: if adding it changes what ld64 produces, it is not.
#[test]
fn ignored_flags_are_actually_inert() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = Sdk::find() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "inert.c",
        "static int helper(int x){ return x*3; }\n\
         int pub_fn(int x){ return helper(x); }\n\
         int main(void){ return pub_fn(14); }\n",
    );

    let claimed_inert: &[&[&str]] = &[
        &["-no_deduplicate"],                // bald does not deduplicate anyway
        &["-dynamic"],                       // the default bald already produces
        &["-no_dead_strip_inits_and_terms"], // bald roots initialisers always
        &["-search_paths_first"],            // already bald's -l search order
        &["-X"],                             // temporary locals bald never emits
    ];

    // What ld64 produced: exit code and symbol count (bytes differ by UUID).
    let fingerprint = |extra: &[&str], tag: &str| -> Option<(Option<i32>, usize)> {
        let out = t.path(&format!("inert_{tag}"));
        let r = Command::new(ld64())
            .args([
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
                "-syslibroot",
                &sdk.path,
                "-o",
            ])
            .arg(&out)
            .arg(&o)
            .args(sdk.libs())
            .args(extra)
            .output()
            .unwrap();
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

/// A `weak_import` symbol may vanish from its dylib without the image
/// failing to load; the fallback path runs instead.
#[test]
fn weak_import_tolerates_a_missing_symbol() {
    let Some(sdk) = native_sdk() else {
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
    let libs = sysroot_libs(&sdk);

    // One install name across both builds, so the executable loads either.
    let build_dylib = |obj: &Path, tag: &str| -> PathBuf {
        t.link_to_ok(
            &format!("libwi_{tag}.dylib"),
            &[obj],
            &[
                &["-dylib", "-install_name", "@rpath/libwi.dylib"][..],
                &libs,
            ]
            .concat(),
        )
    };
    let full_dylib = build_dylib(&full, "full");
    let slim_dylib = build_dylib(&slim, "slim");

    let exe = t.link_to_ok(
        "wi.out",
        &[&m, &full_dylib],
        &[&["-rpath", "@executable_path"][..], &libs].concat(),
    );

    let beside = exe.parent().unwrap().join("libwi.dylib");
    std::fs::copy(&full_dylib, &beside).unwrap();
    assert_eq!(exit_code(&exe), Some(42), "with the symbol present");

    std::fs::copy(&slim_dylib, &beside).unwrap();
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(37),
        "the symbol is gone: dyld should bind null and the fallback should run, \
         not refuse to load the image ({})",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// `-weak_library` emits LC_LOAD_WEAK_DYLIB, so the whole dependency may be
/// absent at runtime.
#[test]
fn weak_library_tolerates_a_missing_dylib() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("wl_lib.c", "int opt_fn(void){ return 5; }\n");
    let m = t.cc(
        "wl_main.c",
        "extern int opt_fn(void) __attribute__((weak_import));\n\
         int main(void){ return &opt_fn ? opt_fn() + 37 : 37; }\n",
    );
    let libs = sysroot_libs(&sdk);
    let dylib = t.link_to_ok(
        "libwl.dylib",
        &[&o],
        &[
            &["-dylib", "-install_name", "@rpath/libwl.dylib"][..],
            &libs,
        ]
        .concat(),
    );

    let dstr = dylib.display().to_string();
    let exe = t.link_to_ok(
        "wl.out",
        &[&m],
        &[
            &["-weak_library", &dstr, "-rpath", "@executable_path"][..],
            &libs,
        ]
        .concat(),
    );

    let weak = load_commands(&std::fs::read(&exe).unwrap())
        .iter()
        .filter(|c| c.cmd == LC_LOAD_WEAK_DYLIB)
        .count();
    assert_eq!(weak, 1, "expected one LC_LOAD_WEAK_DYLIB");

    // The dylib was linked into the same directory, so it is already beside
    // the executable.
    assert_eq!(exit_code(&exe), Some(42), "with the dylib");

    std::fs::rename(&dylib, t.path("libwl.dylib.hidden")).unwrap();
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(37),
        "with the dylib GONE dyld should bind null and the fallback should run: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// A thread-local imported from a dylib gets a bound `__thread_ptrs` slot
/// and works from a second thread too.
#[test]
fn thread_local_imported_from_a_dylib_works() {
    let Some(sdk) = native_sdk() else {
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
    // pthread is declared by hand: `cc` passes no -isysroot.
    let m = t.cc(
        "tls_main.c",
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
    let libs = sysroot_libs(&sdk);
    let dylib = t.link_to_ok(
        "libtls.dylib",
        &[&lib],
        &[
            &["-dylib", "-install_name", "@rpath/libtls.dylib"][..],
            &libs,
        ]
        .concat(),
    );
    let exe = t.link_to_ok(
        "tls.out",
        &[&m, &dylib],
        &[&["-rpath", "@executable_path"][..], &libs].concat(),
    );

    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(42),
        "an imported thread-local misbehaved (1-4 = wrong value on the main \
         thread, 11-13 = wrong on the worker): {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

/// An extern UNSIGNED relocation keeps the addend stored in its field (Swift
/// class metadata stores `rodata + 2`).
#[test]
fn extern_unsigned_relocation_keeps_its_addend() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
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
    let exe = t.link_ok(&[&a, &b], &sdk.libs());
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "an extern UNSIGNED relocation lost its addend (1 = the +2 tag, \
         2 = the +24 offset, 3/4 = the base pointer itself is wrong)"
    );
}

/// A chained bind's inline addend has eight unsigned bits; one symbol used
/// with +300 and -8 needs two import records carrying the addends.
#[test]
fn chained_imports_preserve_wide_and_negative_addends() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let library = t.cc("wide-lib.c", "char target[1024] = { 7 };\n");
    let dylib = t.link_to_ok(
        "libwide.dylib",
        &[&library],
        &sdk.with(&["-dylib", "-install_name", "@rpath/libwide.dylib"]),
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
    let exe = t.link_to_ok("wide", &[&main, &dylib], &sdk.with(&["-rpath", &rpath]));
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "chained import addend was truncated"
    );
    let fixups = fixups_text(&exe);
    assert!(
        fixups.contains("_target + 0x12C") && fixups.contains("_target + 0xFFFFFFFFFFFFFFF8"),
        "wide import addends are not represented in the fixup table:\n{fixups}"
    );

    let exe = t.link_to_ok(
        "wide-classic",
        &[&main, &dylib],
        &sdk.with(&["-no_fixup_chains", "-rpath", &rpath]),
    );
    assert_eq!(exit_code(&exe), Some(42));
}

#[test]
fn thinlto_cache_and_retained_objects_support_incremental_debug_builds() {
    use bald_test_support_lto::cache_snapshot;
    if !can_execute_macho() {
        eprintln!("skipping: requires a macOS arm64 host");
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
        let mut c = bald_test_support_macho::macho::link_command();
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
        eprintln!("skipping: requires a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let stage = t.linker_stage("linker");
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
        eprintln!("skipping: requires a macOS arm64 host");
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
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    for mode in ["full", "thin"] {
        for entry in ["main", "start", "_start"] {
            let t = Md::new();
            let compile = |name: &str, source: &str| compile_xcrun(&t, name, source, mode);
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
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    for (root_mode, member_mode) in [
        ("full", "full"),
        ("thin", "thin"),
        ("full", "thin"),
        ("thin", "full"),
    ] {
        let t = Md::new();
        let compile = |name: &str, source: &str, mode: &str| compile_xcrun(&t, name, source, mode);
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
        let mut link = bald_test_support_macho::macho::link_command();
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

fn compile_xcrun(t: &Md, name: &str, source: &str, mode: &str) -> std::path::PathBuf {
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
}
