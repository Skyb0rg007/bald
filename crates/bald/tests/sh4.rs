//! SuperH SH-4 (little-endian, sh4-linux-gnu) tests.
//!
//! Where the host has `sh4-linux-gnu-gcc` and `qemu-sh4`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic, PIE, shared libraries with copy relocations and lazy
//! binding, every TLS model, and forced unwinding (`pthread_exit`) through a
//! shared library's and the executable's cleanup frames. The same objects
//! are linked with GNU ld where a structural comparison says more than the
//! program's output. Every test skips cleanly when the toolchain or the
//! emulator is missing. (Debian ships no SH `g++`, so C++ is not linked here;
//! the unwinding test runs the same `.eh_frame`/LSDA/personality machinery.)

use bald_test_support_base::cross::Cross;
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};
use std::path::Path;

fn setup() -> Option<Cross> {
    Cross::glibc(
        "sh4-linux-gnu-",
        &["qemu-sh4-static", "qemu-sh4"],
        "/usr/sh4-linux-gnu",
        false,
        "skipping: no sh4-linux-gnu toolchain, sysroot or qemu-sh4",
    )
}

fn hello() -> String {
    include_str!("fixtures/glibc/hello_qsort.c").replace("ARCH", "sh4")
}

fn lib() -> String {
    include_str!("fixtures/glibc/unwind_lib.c").replace("LIBNAME", "libsh")
}

fn main_c() -> String {
    include_str!("fixtures/glibc/unwind_main.c").replace("LIBNAME", "libsh")
}

const TLS: &str = include_str!("fixtures/glibc/tls_models.c");

#[test]
fn glibc_c_programs_run_static_dynamic_and_pie() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
    // Scrt1.o's literal pool holds R_SH_DIR32 words in .text, so SH-4
    // defaults to -z notext, as GNU ld links it; an explicit -z text still
    // refuses them.
    let error = t.fails(&[
        "-O2",
        "-fPIE",
        "-pie",
        "-Wl,-z,text",
        "-o",
        "refused",
        "hello.c",
    ]);
    assert!(
        error.contains("Scrt1.o:(.text+")
            && error.contains("relocation R_SH_DIR32 cannot be used against symbol `main'"),
        "{error}"
    );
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
        t.expect(exe, "sh4 ok 12345 3\n");
    }
    let header = t.readelf(&["-h", "-l"], "pie");
    assert!(header.contains("Renesas / SuperH SH"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("DYN (Position-Independent"), "{header}");
    // GNU ld's shlelf_linux image base and 64 KiB segment alignment.
    let fixed = t.readelf(&["-l"], "dynamic");
    assert!(
        fixed.contains("LOAD           0x000000 0x00400000 0x00400000")
            && fixed.contains("0x10000"),
        "{fixed}"
    );
    // e_flags merge as GNU ld does: static glibc's objects are a mix of
    // sh1, sh2, sh2e and the sh2a-or-sh* variants.
    t.gnu(&["-O2", "-static", "-o", "static-gnu", "hello.c"]);
    assert_eq!(t.header_flags("static"), t.header_flags("static-gnu"));
}

#[test]
fn shared_libraries_copy_relocations_and_unwinding() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", &lib());
    t.write("main.c", &main_c());
    std::fs::create_dir_all(t.path("bald")).unwrap();
    std::fs::create_dir_all(t.path("gnu")).unwrap();
    t.cc(&[
        "-O2",
        "-fPIC",
        "-fexceptions",
        "-shared",
        "-pthread",
        "-o",
        "bald/libsh.so",
        "lib.c",
    ]);
    t.gnu(&[
        "-O2",
        "-fPIC",
        "-fexceptions",
        "-shared",
        "-pthread",
        "-o",
        "gnu/libsh.so",
        "lib.c",
    ]);
    // The same dynamic relocations, against the same symbols, as GNU ld.
    assert_eq!(
        t.dynamic_relocations("bald/libsh.so", "R_SH_"),
        t.dynamic_relocations("gnu/libsh.so", "R_SH_")
    );
    let want = "ok 7 100 8\n";
    for (exe, flags) in [
        // Copy relocations and canonical PLT entries for fp/dp.
        ("nopie", &["-no-pie"][..]),
        ("lazy", &["-no-pie", "-Wl,-z,lazy"][..]),
        // An SH-4 PIE's PLT needs r12, so addresses are symbolic relocations.
        ("pie", &["-fPIE", "-pie"][..]),
        ("pie-lazy", &["-fPIE", "-pie", "-Wl,-z,lazy"][..]),
    ] {
        let mut args = vec!["-O2", "-fexceptions", "-pthread", "-o", exe, "main.c"];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["-Lbald", "-lsh"]);
        t.cc(&args);
        t.expect_in(exe, "bald", want);
        // Either linker's library under bald's executable.
        t.expect_in(exe, "gnu", want);
    }
    // An executable's PLT entries are 20 bytes after a 16-byte PLT0, as mold
    // lays them out (GNU ld's take 28 bytes each). A PIE's PLT0 takes 20
    // bytes, to find `.got.plt` relative to itself rather than through r12;
    // the executable's has no use for those 4 bytes.
    for (exe, plt0) in [("lazy", 16), ("pie-lazy", 20)] {
        let size = |section: &str| t.section_size(exe, section);
        assert_eq!(size(".plt"), plt0 + size(".rela.plt") / 12 * 20, "{exe}");
    }
    let dynamic = t.readelf(&["-d"], "pie");
    assert!(dynamic.contains("TEXTREL"), "Scrt1.o's pool: {dynamic}");
    let relocations = t.readelf(&["-r"], "pie");
    assert!(
        relocations.contains("R_SH_DIR32") && relocations.contains("__libc_start_main"),
        "{relocations}"
    );
}

#[test]
fn every_tls_model_matches_gnu_ld() {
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
    // An executable keeps general-dynamic accesses (mold relaxes nothing on
    // SH-4; GNU ld rewrites the code), and the loader fills in the
    // executable's own module id: symbol-less DTPMOD32s and nothing else.
    let tls: Vec<String> = t
        .dynamic_relocations("global-dynamic-pic", "R_SH_")
        .into_iter()
        .filter(|r| r.contains("TLS"))
        .collect();
    assert!(!tls.is_empty());
    assert!(tls.iter().all(|r| r == "R_SH_TLS_DTPMOD32 "), "{tls:?}");
}

#[test]
fn relocatable_output_keeps_addends_in_place() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", &lib());
    t.write("main.c", &main_c());
    t.gnu(&["-O2", "-fexceptions", "-c", "main.c", "-o", "main.o"]);
    t.gnu(&["-O2", "-fexceptions", "-c", "lib.c", "-o", "lib.o"]);
    t.bald_ok(&["-m", "shlelf_linux", "-r", "main.o", "lib.o", "-o", "r.o"]);
    t.tool("ld", &["-r", "main.o", "lib.o", "-o", "gnu.o"]);
    // GNU ld and mold read SH addends from the relocated word; the records
    // carry 0, and the words carry the rebased addends — byte for byte what
    // GNU ld writes.
    let relocations = t.readelf(&["-r"], "r.o");
    assert!(relocations.contains(".rela.text"), "{relocations}");
    for line in relocations.lines().filter(|line| line.contains("R_SH_")) {
        assert!(line.split_whitespace().last() == Some("0"), "{line}");
    }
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
}

#[test]
fn gc_sections_icf_and_emit_relocs() {
    let Some(t) = setup() else {
        return;
    };
    t.write("gc.c", include_str!("fixtures/glibc/gc_icf.c"));
    t.cc(&[
        "-O2",
        "-ffunction-sections",
        "-static",
        "-o",
        "gc",
        "gc.c",
        "-Wl,--gc-sections,--icf=all,--emit-relocs",
    ]);
    t.expect("gc", "6 43\n");
    let addr = |name: &str| t.symbol("gc", name);
    assert_eq!(addr("unused"), None, "--gc-sections kept it");
    assert_eq!(addr("twin1"), addr("twin2"), "--icf=all did not fold");
    // --emit-relocs records follow the object convention: addend 0.
    let relocations = t.readelf(&["-r"], "gc");
    let text: Vec<&str> = relocations
        .lines()
        .skip_while(|line| !line.contains("'.rela.text'"))
        .filter(|line| line.contains("R_SH_"))
        .collect();
    assert!(!text.is_empty(), "{relocations}");
    assert!(
        text.iter()
            .all(|line| line.split_whitespace().last() == Some("0"))
    );
}

#[test]
fn unsupported_forms_are_refused_by_name() {
    let Some(t) = setup() else {
        return;
    };
    let asm = |name: &str, text: &str| {
        t.write(&format!("{name}.s"), text);
        t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
    };
    // glibc's SH loader has no IRELATIVE; mold refuses ifunc here too.
    asm(
        "ifunc",
        "\t.text\n\t.globl f\n\t.type f,%gnu_indirect_function\nf:\n\trts\n\tnop\n\
         \t.globl _start\n_start:\n\tmov.l 1f,r0\n\trts\n\tnop\n\t.align 2\n1:\t.long f\n",
    );
    let out = t.bald(&["-m", "shlelf_linux", "ifunc.o", "-o", "ifunc"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("ifunc"), "{err}");
    // A relaxation-era branch relocation outside mold's set.
    asm(
        "branch",
        "\t.text\n\t.globl _start\n_start:\n\t.reloc ., R_SH_IND12W, other\n\tbra 0f\n\tnop\n\
         0:\trts\n\tnop\n\t.globl other\nother:\n\trts\n\tnop\n",
    );
    let out = t.bald(&["-m", "shlelf_linux", "branch.o", "-o", "branch"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("R_SH_IND12W is not supported"), "{err}");
    // `-mrelax`'s markers are named too, as readelf names them.
    asm(
        "code",
        "\t.text\n\t.globl _start\n_start:\n\t.reloc ., R_SH_CODE, 0\n\trts\n\tnop\n",
    );
    let out = t.bald(&["-m", "shlelf_linux", "code.o", "-o", "code"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("R_SH_CODE is not supported"), "{err}");
    // A big-endian emulation is not this target.
    let out = t.bald(&["-m", "shelf_linux", "-r", "branch.o", "-o", "big.o"]);
    assert!(!out.status.success());
    // SH's RELA dynamic relocations still read in-place addends in glibc.
    let out = t.bald(&["--no-apply-dynamic-relocs", "-r", "branch.o", "-o", "x.o"]);
    assert!(!out.status.success());
}

/// A PC-relative word, a call or a GOT-relative offset bound to an absolute
/// symbol cannot be carried out in a PIE or a shared library (it would land
/// at the load address plus the value): refused, as mold refuses REL32. A
/// GOT load, a `--defsym` value and a position-dependent executable are fine.
#[test]
fn pc_relative_references_to_absolute_symbols_are_refused_in_pic_output() {
    let Some(t) = setup() else {
        return;
    };
    let source = |name: &str, word: &str| {
        t.write(
            &format!("{name}.s"),
            &format!(
                "\t.text\n\t.globl f\nf:\n\trts\n\tnop\n\t.align 2\n\t{word}\n\
                 \t.globl abs1\n\t.hidden abs1\nabs1 = 0x5000\n"
            ),
        );
        t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
    };
    for (name, word, rtype) in [
        ("rel", ".long abs1 - .", "R_SH_REL32"),
        ("plt", ".long abs1@PLT", "R_SH_PLT32"),
        ("gotoff", ".long abs1@GOTOFF", "R_SH_GOTOFF"),
    ] {
        source(name, word);
        let object = format!("{name}.o");
        for kind in ["-pie", "-shared"] {
            let refused = t.bald(&[kind, "-e", "f", &object, "-o", "out"]);
            let stderr = String::from_utf8_lossy(&refused.stderr);
            assert!(
                !refused.status.success()
                    && stderr.contains(&format!("{rtype} cannot refer to absolute symbol `abs1`")),
                "{name} {kind}: {stderr}"
            );
        }
        t.bald_ok(&["-e", "f", &object, "-o", "fixed"]);
    }
    source("got", ".long abs1@GOT");
    t.bald_ok(&["-pie", "-e", "f", "got.o", "-o", "got"]);
    t.write(
        "defsym.s",
        "\t.text\n\t.globl f\nf:\n\trts\n\tnop\n\t.align 2\n\t.long dabs - .\n",
    );
    t.tool("as", &["defsym.s", "-o", "defsym.o"]);
    t.bald_ok(&[
        "-pie",
        "-e",
        "f",
        "--defsym=dabs=0x5000",
        "defsym.o",
        "-o",
        "defsym",
    ]);
}

/// In a shared library a PC-relative word or an offset from the GOT cannot
/// reach a symbol the loader may bind elsewhere: refused, as mold refuses
/// REL32 against data and lld refuses both on the targets it has. Calls
/// through the PLT, -Bsymbolic, protected and hidden symbols, and
/// executables keep linking.
#[test]
fn pc_relative_references_to_preemptible_symbols_are_refused_in_shared_libraries() {
    let Some(t) = setup() else {
        return;
    };
    let assemble = |src: &Path| {
        let obj = src.with_extension("o");
        t.tool("as", &[src.to_str().unwrap(), "-o", obj.to_str().unwrap()]);
        obj
    };
    let target = Target {
        header: "",
        ret: "rts\nnop",
        call: ".align 2\n.long fn@PLT",
        assemble: &assemble,
    };
    check_preemptible_references(
        t.dir.path(),
        &target,
        &[
            Reference {
                name: "rel32",
                body: ".align 2\n.long SYM - .",
                rtype: "R_SH_REL32",
            },
            Reference {
                name: "gotoff",
                body: ".align 2\n.long SYM@GOTOFF",
                rtype: "R_SH_GOTOFF",
            },
        ],
    );
}
