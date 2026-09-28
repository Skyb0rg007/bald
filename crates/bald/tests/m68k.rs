//! Motorola 68000 family (m68k-linux-gnu: big-endian ELFCLASS32, RELA) tests.
//!
//! Where the host has `m68k-linux-gnu-gcc` and `qemu-m68k`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic, PIE, shared libraries with copy relocations, canonical
//! PLT entries and lazy binding, every TLS model with 32- and 16-bit GOT
//! offsets, interposition of a library's call to its own export, and forced
//! unwinding (`pthread_exit`) through a shared library's and the
//! executable's cleanup frames. The same objects are linked with GNU ld (and
//! mold, when its reference binary is present) where a structural
//! comparison says more than the program's output. Every test skips cleanly
//! when the toolchain or the emulator is missing. (Debian ships no m68k
//! `g++`, so C++ is not linked here; the unwinding tests run the same
//! `.eh_frame`/LSDA/personality machinery.)

use bald_test_support_base::cross::{Cross, Ld};

fn setup() -> Option<Cross> {
    Cross::glibc(
        "m68k-linux-gnu-",
        &["qemu-m68k-static", "qemu-m68k"],
        "/usr/m68k-linux-gnu",
        false,
        "skipping: no m68k-linux-gnu toolchain, sysroot or qemu-m68k",
    )
}

/// Dynamic relocation types and the symbols they name, sorted. GNU ld also
/// gives a PIC library's personality routine, which only `DW.ref.*` data
/// names, a PLT entry nothing calls; mold and bald do not.
fn dynamic_relocations(t: &Cross, name: &str) -> Vec<String> {
    let mut out = t.dynamic_relocations(name, "R_68K_");
    out.retain(|r| !r.starts_with("R_68K_JMP_SLOT __gcc_personality_v0"));
    out
}

/// A shared object's non-local dynamic symbols as sorted (type, binding,
/// name) triples.
fn dynamic_symbols(t: &Cross, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .readelf(&["--dyn-syms"], name)
        .lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            (w.len() >= 8 && w[0].ends_with(':') && w[4] != "LOCAL")
                .then(|| format!("{} {} {}", w[3], w[4], w[7]))
        })
        .collect();
    out.sort();
    out
}

/// The program header types, in order, and PT_TLS's sizes and alignment.
fn segments(t: &Cross, name: &str) -> (Vec<String>, Option<String>) {
    let text = t.readelf(&["-l"], name);
    let rows: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .filter(|w| w.len() >= 7 && w[1].starts_with("0x"))
        .collect();
    let types = rows.iter().map(|w| w[0].to_string()).collect();
    let tls = rows
        .iter()
        .find(|w| w[0] == "TLS")
        .map(|w| format!("{} {} {}", w[4], w[5], w[w.len() - 1]));
    (types, tls)
}

fn hello() -> String {
    include_str!("fixtures/glibc/hello_qsort.c").replace("ARCH", "m68k")
}

fn lib() -> String {
    include_str!("fixtures/glibc/unwind_lib.c").replace("LIBNAME", "libm6")
}

fn main_c() -> String {
    include_str!("fixtures/glibc/unwind_main.c").replace("LIBNAME", "libm6")
}

const TLS: &str = include_str!("fixtures/glibc/tls_models.c");

#[test]
fn glibc_c_programs_run_static_dynamic_and_pie() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
    for (exe, flags) in [
        ("static", &["-static"][..]),
        ("dynamic", &["-no-pie"][..]),
        ("pie", &["-fPIE", "-pie"][..]),
        ("lazy", &["-Wl,-z,lazy"][..]),
        ("now", &["-fPIE", "-pie", "-Wl,-z,now"][..]),
    ] {
        let mut args = vec!["-O2", "-o", exe, "hello.c"];
        args.extend_from_slice(flags);
        t.cc(&args);
        t.expect(exe, "m68k ok 12345 3\n");
    }
    let header = t.readelf(&["-h", "-l"], "pie");
    assert!(header.contains("MC68000"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("DYN (Position-Independent"), "{header}");
    // GNU ld's m68kelf image base and 8 KiB segment alignment.
    let fixed = t.readelf(&["-l"], "dynamic");
    assert!(
        fixed.contains("LOAD           0x000000 0x80000000 0x80000000") && fixed.contains("0x2000"),
        "{fixed}"
    );
    // mold's PLT: an 18-byte PLT0 and 14-byte entries.
    assert_eq!(
        t.section_size("lazy", ".plt"),
        18 + t.section_size("lazy", ".rela.plt") / 12 * 14
    );
    // The same header flags and segment kinds as GNU ld.
    t.gnu(&["-O2", "-static", "-o", "static-gnu", "hello.c"]);
    t.gnu(&["-O2", "-no-pie", "-o", "dynamic-gnu", "hello.c"]);
    assert_eq!(t.header_flags("static"), t.header_flags("static-gnu"));
    let kinds = |name: &str| {
        let mut kinds = segments(&t, name).0;
        kinds.sort();
        kinds.dedup();
        kinds
    };
    for kind in kinds("dynamic-gnu") {
        assert!(kinds("dynamic").contains(&kind), "no {kind} segment");
    }
    // Compressed debug sections carry an Elf32_Chdr in the target's order.
    t.cc(&[
        "-O2",
        "-g",
        "-o",
        "debug",
        "hello.c",
        "-Wl,--compress-debug-sections=zlib",
    ]);
    t.expect("debug", "m68k ok 12345 3\n");
    let info = t.readelf(&["--debug-dump=info"], "debug");
    assert!(
        info.contains("hello.c") && !info.contains("Warning"),
        "{info}"
    );
}

#[test]
fn shared_libraries_match_gnu_ld_and_mold_and_unwind() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", &lib());
    t.write("main.c", &main_c());
    let mut linkers = vec![("bald", Ld::Bald), ("gnu", Ld::Gnu)];
    if t.mold_dir().is_some() {
        linkers.push(("mold", Ld::Mold));
    }
    // -fPIC names GOT slots with 32-bit offsets, -fpic with 16-bit ones.
    for pic in ["-fPIC", "-fpic"] {
        for &(dir, ld) in &linkers {
            std::fs::create_dir_all(t.path(dir)).unwrap();
            let out = format!("{dir}/libm6.so");
            t.ok(
                "gcc",
                ld,
                &[
                    "-O2",
                    pic,
                    "-fexceptions",
                    "-shared",
                    "-pthread",
                    "-o",
                    &out,
                    "lib.c",
                ],
            );
        }
        let (bald_lib, gnu_lib) = ("bald/libm6.so", "gnu/libm6.so");
        // The same dynamic relocations, against the same symbols, and the
        // same exports and imports as GNU ld.
        assert_eq!(
            dynamic_relocations(&t, bald_lib),
            dynamic_relocations(&t, gnu_lib)
        );
        assert_eq!(dynamic_symbols(&t, bald_lib), dynamic_symbols(&t, gnu_lib));
        assert_eq!(segments(&t, bald_lib).1, segments(&t, gnu_lib).1, "PT_TLS");
        let want = "ok 7 100 8\n";
        for (exe, flags) in [
            // Copy relocations and canonical PLT entries for fp/dp.
            ("nopie", &["-no-pie"][..]),
            ("lazy", &["-no-pie", "-Wl,-z,lazy"][..]),
            ("pie", &["-fPIE", "-pie"][..]),
            ("pie-lazy", &["-fPIE", "-pie", "-Wl,-z,lazy"][..]),
        ] {
            let mut args = vec!["-O2", "-fexceptions", "-pthread", "-o", exe, "main.c"];
            args.extend_from_slice(flags);
            args.extend_from_slice(&["-Lbald", "-lm6"]);
            t.cc(&args);
            // Every linker's library under bald's executable.
            for (dir, _) in &linkers {
                t.expect_in(exe, dir, want);
            }
            // And bald's library under GNU ld's executable.
            let gnu_exe = format!("gnu-{exe}");
            args[4] = &gnu_exe;
            t.gnu(&args);
            t.expect_in(&gnu_exe, "bald", want);
        }
    }
    let relocations = t.readelf(&["-r"], "nopie");
    assert!(
        relocations.contains("R_68K_COPY") && relocations.contains("R_68K_JMP_SLOT"),
        "{relocations}"
    );
}

#[test]
fn a_library_call_to_its_own_export_can_be_interposed() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "lib.c",
        "int helper(int x) { return x + 1; }\nint compute(int x) { return helper(x) * 10; }\n",
    );
    t.write("pre.c", "int helper(int x) { return x + 5; }\n");
    t.write(
        "main.c",
        "#include <stdio.h>\nint compute(int);\n\
         int main(void) { printf(\"%d\\n\", compute(1)); return 0; }\n",
    );
    t.cc(&["-O2", "-fPIC", "-shared", "-o", "libc1.so", "lib.c"]);
    t.cc(&["-O2", "-fPIC", "-shared", "-o", "libpre.so", "pre.c"]);
    t.cc(&["-O2", "-o", "main", "main.c", "-L.", "-lc1"]);
    t.expect("main", "20\n");
    let preload = t.path("libpre.so").display().to_string();
    let (out, code) = t.run("main", &[("LD_PRELOAD", &preload)]);
    assert_eq!((out.as_str(), code), ("60\n", Some(0)));
    // -Bsymbolic binds the call inside the library.
    t.cc(&[
        "-O2",
        "-fPIC",
        "-shared",
        "-Wl,-Bsymbolic",
        "-o",
        "libc1.so",
        "lib.c",
    ]);
    let (out, code) = t.run("main", &[("LD_PRELOAD", &preload)]);
    assert_eq!((out.as_str(), code), ("20\n", Some(0)));
}

#[test]
fn every_tls_model_runs_everywhere() {
    let Some(t) = setup() else {
        return;
    };
    t.write("tls.c", TLS);
    for model in [
        "global-dynamic",
        "local-dynamic",
        "initial-exec",
        "local-exec",
    ] {
        for (kind, flags) in [
            ("exe", &["-no-pie"][..]),
            ("pie", &["-fPIE", "-pie"][..]),
            ("pic", &["-fPIC"][..]),
            ("small-pic", &["-fpic"][..]),
            ("static", &["-static"][..]),
        ] {
            let exe = format!("{model}-{kind}");
            let model_flag = format!("-ftls-model={model}");
            let mut args = vec!["-O2", model_flag.as_str(), "-o", exe.as_str(), "tls.c"];
            args.extend_from_slice(flags);
            t.cc(&args);
            t.expect(&exe, "tls 23 1\n");
        }
    }
    // Nothing is relaxed on m68k: an executable keeps general-dynamic
    // accesses, and the loader fills in its own module id, which the
    // symbol-less DTPMOD32s ask for (the offsets are link-time constants,
    // biased by 0x8000).
    let tls: Vec<String> = dynamic_relocations(&t, "global-dynamic-pic")
        .into_iter()
        .filter(|r| r.contains("TLS"))
        .collect();
    assert!(!tls.is_empty());
    assert!(tls.iter().all(|r| r == "R_68K_TLS_DTPMOD32 "), "{tls:?}");
    // A static executable's TLS segment is GNU ld's.
    t.gnu(&[
        "-O2",
        "-ftls-model=global-dynamic",
        "-static",
        "-o",
        "gnu-static",
        "tls.c",
    ]);
    assert_eq!(
        segments(&t, "global-dynamic-static").1,
        segments(&t, "gnu-static").1
    );
}

/// Every narrow and GOT/PLT-relative relocation form, which GCC rarely or
/// never emits, checked at run time against its 32-bit twin (see the
/// fixture). mold refuses R_68K_PLT32O and checks R_68K_TLS_LE16 as
/// unsigned; GNU ld asserts on the object, so there is nothing to compare.
#[test]
fn every_relocation_form_agrees_with_its_32_bit_twin() {
    let Some(t) = setup() else {
        return;
    };
    t.write("forms.s", include_str!("fixtures/m68k_forms.s"));
    t.tool("as", &["forms.s", "-o", "forms.o"]);
    t.bald_ok(&["-m", "m68kelf", "-static", "forms.o", "-o", "forms"]);
    let (output, code) = t.run("forms", &[]);
    assert_eq!(code, Some(0), "check {code:?} failed: {output}");
}

#[test]
fn relocatable_output_gc_icf_and_emit_relocs() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", &lib());
    t.write("main.c", &main_c());
    t.gnu(&["-O2", "-fexceptions", "-c", "main.c", "-o", "main.o"]);
    t.gnu(&["-O2", "-fexceptions", "-c", "lib.c", "-o", "lib.o"]);
    t.bald_ok(&["-m", "m68kelf", "-r", "main.o", "lib.o", "-o", "r.o"]);
    t.tool("ld", &["-r", "main.o", "lib.o", "-o", "gnu.o"]);
    // Big-endian RELA records, and section bytes identical to GNU ld's.
    let relocations = t.readelf(&["-r"], "r.o");
    assert!(
        relocations.contains("R_68K_TLS_LE32") && relocations.contains("lib_exit_through"),
        "{relocations}"
    );
    let text = |path: &str| {
        t.tool(
            "objcopy",
            &["-O", "binary", "-j", ".text", path, "/dev/stdout"],
        )
        .stdout
    };
    assert_eq!(text("r.o"), text("gnu.o"));
    t.cc(&["-pthread", "-o", "linked", "r.o"]);
    t.expect("linked", "ok 7 100 8\n");
    t.cc(&["-static", "-pthread", "-o", "linked-static", "r.o"]);
    t.expect("linked-static", "ok 7 100 8\n");

    t.write("gc.c", include_str!("fixtures/glibc/gc_icf.c"));
    for (exe, flags) in [
        ("gc-static", &["-static"][..]),
        ("gc-pie", &["-fPIE", "-pie"][..]),
    ] {
        let mut args = vec![
            "-O2",
            "-g",
            "-ffunction-sections",
            "-o",
            exe,
            "gc.c",
            "-Wl,--gc-sections,--icf=all,--emit-relocs",
        ];
        args.extend_from_slice(flags);
        t.cc(&args);
        t.expect(exe, "6 43\n");
        let addr = |name: &str| t.symbol(exe, name);
        assert_eq!(addr("unused"), None, "--gc-sections kept it");
        assert_eq!(addr("twin1"), addr("twin2"), "--icf=all did not fold");
        let relocations = t.readelf(&["-r"], exe);
        assert!(
            relocations.contains("'.rela.text'") && relocations.contains("R_68K_PLT32"),
            "{relocations}"
        );
    }
}

#[test]
fn unsupported_forms_are_refused_by_name() {
    let Some(t) = setup() else {
        return;
    };
    // The m68k psABI has no IRELATIVE; mold refuses ifunc too.
    t.write(
        "ifunc.s",
        "\t.text\n\t.globl f\n\t.type f,%gnu_indirect_function\nf:\trts\n\
         \t.globl _start\n_start:\tjsr f\n",
    );
    t.tool("as", &["ifunc.s", "-o", "ifunc.o"]);
    let out = t.bald(&["-m", "m68kelf", "ifunc.o", "-o", "ifunc"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("not supported on m68k"),
        "{err}"
    );
    // Local-exec in a shared library, and a byte order that is not this
    // target's.
    t.write("tls.c", TLS);
    let out = t.driver(
        "gcc",
        Ld::Bald,
        &[
            "-O2",
            "-ftls-model=local-exec",
            "-fPIC",
            "-shared",
            "-o",
            "le.so",
            "tls.c",
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("R_68K_TLS_LE32"), "{err}");
    let out = t.bald(&["-EL", "-m", "m68kelf", "ifunc.o", "-o", "x"]);
    assert!(!out.status.success());
    let out = t.driver("gcc", Ld::Bald, &["-o", "x", "tls.c", "-Wl,--gdb-index"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--gdb-index"), "{err}");
}
