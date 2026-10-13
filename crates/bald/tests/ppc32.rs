//! 32-bit PowerPC (powerpc-linux-gnu: big-endian ELFCLASS32, RELA, the
//! secure-PLT SysV ABI) tests.
//!
//! Where the host has `powerpc-linux-gnu-gcc` and `qemu-ppc`, these link real
//! glibc C programs with bald (as the compiler driver's `ld`) and run them:
//! static, dynamic and PIE executables, shared libraries built `-fpic` (GOT
//! through r30 = `_GLOBAL_OFFSET_TABLE_`) and `-fPIC` (per-object `.got2`
//! tables), eager and lazy binding, every TLS model, IFUNC, inline PLT
//! calls (`-mlongcall`, `-fno-plt`), range-extension thunks, and forced
//! unwinding (`pthread_exit`) through a library's and the executable's
//! cleanup frames. The same objects go through GNU ld (and mold, when its
//! reference binary is present) where a structural comparison says more
//! than a program's output. Every test skips cleanly when the toolchain or
//! the emulator is missing. (Debian ships no powerpc `g++`, so C++ is not
//! linked here; the unwinding tests run the same `.eh_frame`/LSDA/
//! personality machinery.)

use bald_test_support_base::cross::{Cross, Ld};

fn setup() -> Option<Cross> {
    Cross::glibc(
        "powerpc-linux-gnu-",
        &["qemu-ppc-static", "qemu-ppc"],
        "/usr/powerpc-linux-gnu",
        false,
        "skipping: no powerpc-linux-gnu toolchain, sysroot or qemu-ppc",
    )
}

/// Dynamic relocations as sorted `type symbol` pairs. GNU ld calls
/// `__tls_get_addr_opt`, its own optimization of `__tls_get_addr`.
fn relocations(t: &Cross, name: &str) -> Vec<String> {
    let mut out: Vec<String> = t
        .dynamic_relocations(name, "R_PPC_")
        .iter()
        .map(|r| {
            let r = r.split('@').next().unwrap_or("");
            match r.strip_suffix(" __tls_get_addr_opt") {
                Some(kind) => format!("{kind} __tls_get_addr"),
                None => r.to_string(),
            }
        })
        .collect();
    out.sort();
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
            (w.len() >= 8 && w[0].ends_with(':') && w[4] != "LOCAL").then(|| {
                let name = w[7].replace("__tls_get_addr_opt@GLIBC_2.22", "__tls_get_addr");
                let name = name.split('@').next().unwrap_or("").to_string();
                format!("{} {} {name}", w[3], w[4])
            })
        })
        .collect();
    out.sort();
    out
}

fn hello() -> String {
    include_str!("fixtures/glibc/hello_tls.c").replace("ARCH", "ppc32")
}

#[test]
fn static_dynamic_and_position_independent_programs_run() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
    for (exe, mode) in [("static", "-static"), ("nopie", "-no-pie"), ("pie", "-pie")] {
        t.cc(&[mode, "-fPIE", "-O2", "hello.c", "-o", exe]);
        t.expect(exe, "ppc32 ok 41 1\n");
    }
    let header = t.readelf(&["-h"], "nopie");
    assert!(header.contains("big endian"), "{header}");
    assert!(header.contains("ELF32"), "{header}");
    assert!(header.contains("PowerPC"), "{header}");
    // GNU ld's text-segment start for a fixed-position ppc32 executable,
    // and its 64 KiB segment alignment.
    let segments = t.readelf(&["-l"], "nopie");
    assert!(segments.contains("0x10000000"), "{segments}");
    assert!(segments.contains("0x10000"), "{segments}");
    // The secure PLT: DT_PLTGOT names the first slot, DT_PPC_GOT the three
    // words before it.
    let dynamic = t.readelf(&["-d"], "nopie");
    assert!(dynamic.contains("(PPC_GOT)"), "{dynamic}");
    // `-m` names the target; a byte order that is not the target's is not.
    t.cc(&["-Wl,-m,elf32ppclinux", "hello.c", "-o", "emulation"]);
    t.expect("emulation", "ppc32 ok 41 1\n");
    let error = t.fails(&["hello.c", "-Wl,-EL", "-o", "le"]);
    assert!(error.contains("-EL does not match"), "{error}");
}

const LIB: &str = include_str!("fixtures/glibc/dso_lib.c");

const MAIN: &str = include_str!("fixtures/glibc/dso_main.c");

const MAIN_OUT: &str = "113 42 77 100 5 11 1 9\n6 113\n";

#[test]
fn shared_libraries_bind_eagerly_and_lazily_and_match_gnu_ld_and_mold() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", LIB);
    t.write("main.c", MAIN);
    // `-fpic` reaches the GOT from r30 = `_GLOBAL_OFFSET_TABLE_`; `-fPIC`
    // keeps per-object `.got2` tables and calls with a PLTREL24 addend.
    for pic in ["-fpic", "-fPIC"] {
        t.cc(&[pic, "-shared", "-O2", "lib.c", "-o", "libl.so"]);
        for (exe, mode) in [
            ("nopie", &["-no-pie"][..]),
            ("pie", &["-fPIE", "-pie"]),
            ("now", &["-Wl,-z,now"]),
            ("lazy", &["-Wl,-z,lazy"]),
            ("sysv", &["-Wl,--hash-style=sysv"]),
            ("both", &["-Wl,--hash-style=both"]),
        ] {
            let mut args = mode.to_vec();
            args.extend([pic, "-O2", "main.c", "-L.", "-ll", "-o", exe]);
            t.cc(&args);
            t.expect(exe, MAIN_OUT);
        }
        // Every call through the PLT header and the resolver, not just the
        // first.
        let (out, code) = t.run("lazy", &[("LD_BIND_NOT", "1")]);
        assert_eq!((out.as_str(), code), (MAIN_OUT, Some(0)), "{pic}");
        // The same objects through GNU ld: identical dynamic relocations
        // and symbols, and each linker's library under the other's program.
        t.gnu(&[pic, "-shared", "-O2", "lib.c", "-o", "libgnu.so"]);
        t.gnu(&[
            "-fPIE",
            "-pie",
            pic,
            "-O2",
            "main.c",
            "libgnu.so",
            "-o",
            "gnu",
        ]);
        t.cc(&[
            "-fPIE",
            "-pie",
            pic,
            "-O2",
            "main.c",
            "libgnu.so",
            "-o",
            "pie-gnu-lib",
        ]);
        assert_eq!(relocations(&t, "libl.so"), relocations(&t, "libgnu.so"));
        assert_eq!(
            dynamic_symbols(&t, "libl.so"),
            dynamic_symbols(&t, "libgnu.so")
        );
        t.expect("pie-gnu-lib", MAIN_OUT);
        std::fs::copy(t.path("libl.so"), t.path("libgnu.so")).unwrap();
        t.expect("gnu", MAIN_OUT);
    }
    // A PIE's `.got2` words take symbolic relocations, as GNU ld's and
    // mold's do, rather than copies or canonical PLT entries.
    let relocs = relocations(&t, "pie");
    assert!(
        relocs.contains(&"R_PPC_ADDR32 lib_data".to_string()),
        "{relocs:?}"
    );
    assert!(
        !relocs.iter().any(|r| r.starts_with("R_PPC_COPY")),
        "{relocs:?}"
    );
    // A fixed-position executable's half-address references copy the data.
    t.cc(&[
        "-fno-pic", "-no-pie", "-O2", "main.c", "-L.", "-ll", "-o", "abs",
    ]);
    t.expect("abs", MAIN_OUT);
    let relocs = relocations(&t, "abs");
    assert!(
        relocs.contains(&"R_PPC_COPY lib_data".to_string()),
        "{relocs:?}"
    );
    if t.mold_dir().is_some() {
        t.ok(
            "gcc",
            Ld::Mold,
            &["-fPIC", "-shared", "-O2", "lib.c", "-o", "libmold.so"],
        );
        t.cc(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libl.so"]);
        // mold gives crti's guarded `__gmon_start__` call no PLT entry.
        let ours: Vec<String> = relocations(&t, "libl.so")
            .into_iter()
            .filter(|r| r != "R_PPC_JMP_SLOT __gmon_start__")
            .collect();
        assert_eq!(ours, relocations(&t, "libmold.so"));
    }
}

const TLS: &str = include_str!("fixtures/glibc/tls_ext.c");

const TLS_MAIN: &str = include_str!("fixtures/glibc/tls_threads.c");

#[test]
fn every_tls_model_links_statically_dynamically_and_in_a_library() {
    let Some(t) = setup() else {
        return;
    };
    t.write("tls.c", TLS);
    t.write("main.c", TLS_MAIN);
    t.write("def.c", "__thread int ext = 1000;\n");
    t.cc(&["-O2", "-fPIE", "-c", "main.c", "def.c"]);
    t.cc(&["-fPIC", "-shared", "def.c", "-o", "libdef.so"]);
    for model in [
        "global-dynamic",
        "local-dynamic",
        "initial-exec",
        "local-exec",
    ] {
        for pic in ["-fpic", "-fPIC"] {
            let pic = if model == "local-exec" { "-fPIE" } else { pic };
            let object = format!("{model}{pic}.o");
            let flag = format!("-ftls-model={model}");
            t.cc(&["-O2", pic, &flag, "-c", "tls.c", "-o", &object]);
            // mold relaxes no ppc32 TLS access, and neither does bald: a
            // static link calls libc.a's `__tls_get_addr`.
            for mode in ["-static", "-no-pie", "-pie"] {
                let exe = format!("{model}{pic}{mode}");
                t.cc(&[mode, &object, "main.o", "def.o", "-o", &exe, "-lpthread"]);
                t.expect(&exe, "1048 1048\n");
            }
            if model == "local-exec" {
                continue;
            }
            // Kept in a library: DTPMOD/DTPREL and TPREL for the loader.
            let lib = format!("lib{}{pic}.so", model.replace('-', ""));
            t.cc(&["-shared", &object, "-o", &lib]);
            let exe = format!("{model}{pic}-dso");
            t.cc(&["main.o", &lib, "-L.", "-ldef", "-o", &exe, "-lpthread"]);
            // `ext` forced local-dynamic names this library's block.
            let want = if model == "local-dynamic" {
                "48 48\n"
            } else {
                "1048 1048\n"
            };
            t.expect(&exe, want);
        }
    }
    let relocs = relocations(&t, "libglobaldynamic-fPIC.so");
    assert!(
        relocs.iter().any(|r| r == "R_PPC_DTPMOD32 ext"),
        "{relocs:?}"
    );
    assert!(
        relocs.iter().any(|r| r == "R_PPC_DTPREL32 ext"),
        "{relocs:?}"
    );
    let relocs = relocations(&t, "libinitialexec-fpic.so");
    assert!(
        relocs.iter().any(|r| r == "R_PPC_TPREL32 ext"),
        "{relocs:?}"
    );
    assert!(
        t.readelf(&["-d"], "libinitialexec-fpic.so")
            .contains("STATIC_TLS")
    );
}

const THROWER: &str = r#"
#include <pthread.h>
#include <stdio.h>
void thrower(int x) { if (x) { printf("exiting %d\n", x); fflush(stdout); pthread_exit((void *)(long)x); } }
"#;

const CATCHER: &str = r#"
#include <stdio.h>
#include <pthread.h>
void thrower(int);
static int cleaned;
static void cleanup(int *p) { cleaned = *p; }
int foo1(int x) { return x * 7 + 3; }
int foo2(int x) { return x * 7 + 3; }
static void *body(void *arg) {
    int __attribute__((cleanup(cleanup))) v = foo1(2) + foo2(3);
    thrower(v);
    return 0;
}
int main(void) {
    pthread_t t; void *r;
    pthread_create(&t, 0, body, 0); pthread_join(t, &r);
    printf("cleaned %d ret %ld\n", cleaned, (long)r);
    return 0;
}
"#;

const UNWOUND: &str = "exiting 41\ncleaned 41 ret 41\n";

#[test]
fn forced_unwinding_crosses_a_library_and_survives_gc_icf_and_relocatable_links() {
    let Some(t) = setup() else {
        return;
    };
    t.write("thrower.c", THROWER);
    t.write("catcher.c", CATCHER);
    let eh = "-fexceptions";
    t.cc(&[
        "-fPIC",
        "-shared",
        "-O2",
        eh,
        "thrower.c",
        "-o",
        "libthrower.so",
    ]);
    // Non-PIC code names its personality routine by absolute address in
    // the CIE: the import needs a canonical PLT entry.
    t.cc(&[
        "-O2",
        eh,
        "catcher.c",
        "-L.",
        "-lthrower",
        "-o",
        "dso",
        "-lpthread",
    ]);
    t.expect("dso", UNWOUND);
    t.cc(&[
        "-O2",
        "-g",
        eh,
        "-ffunction-sections",
        "-c",
        "thrower.c",
        "catcher.c",
    ]);
    t.cc(&[
        "-static",
        "thrower.o",
        "catcher.o",
        "-o",
        "static",
        "-lpthread",
    ]);
    t.expect("static", UNWOUND);
    t.cc(&[
        "thrower.o",
        "catcher.o",
        "-Wl,--gc-sections,--icf=all,--build-id,--emit-relocs,--compress-debug-sections=zlib",
        "-o",
        "gc",
        "-lpthread",
    ]);
    t.expect("gc", UNWOUND);
    assert!(t.readelf(&["-n"], "gc").contains("Build ID"));
    assert!(t.readelf(&["-r"], "gc").contains("R_PPC_REL24"));
    // A big-endian relocatable object that both linkers take back.
    t.cc(&["-r", "thrower.o", "catcher.o", "-o", "partial.o"]);
    assert!(t.readelf(&["-h"], "partial.o").contains("big endian"));
    t.cc(&["partial.o", "-o", "relinked", "-lpthread"]);
    t.expect("relinked", UNWOUND);
    t.gnu(&["partial.o", "-o", "gnu-relinked", "-lpthread"]);
    t.expect("gnu-relinked", UNWOUND);
}

const CALLS_LIB: &str = r#"
#include <stdio.h>
extern int ext_data;
int ext_fn(int x) { return x + 1; }
__attribute__((weak)) void maybe(void);
int lib(int x) { if (maybe) maybe(); printf("lib %d\n", ext_fn(x) + ext_data); return 0; }
"#;

const CALLS_MAIN: &str = r#"
int ext_data = 100;
int lib(int);
static int one(void) { return 1; }
static void *pick(void) { void *p = (void *)(one); __asm__("" : "+r"(p)); return p; }
int ifn(void) __attribute__((ifunc("pick")));
__attribute__((weak)) void maybe2(void);
int main(void) { if (maybe2) maybe2(); int (*volatile p)(void) = ifn; return lib(ifn() + p()); }
"#;

#[test]
fn inline_plt_calls_ifuncs_and_weak_calls_bind() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", CALLS_LIB);
    t.write("main.c", CALLS_MAIN);
    // `-mlongcall` and `-fno-plt` load the callee from its GOT slot
    // relative to r30 (`.got2` + 0x8000 under -fPIC, the GOT under -fpic)
    // or absolutely (`lis`) in fixed-position code.
    for (lib, flags) in [
        ("libpiclong.so", &["-fpic", "-mlongcall"][..]),
        ("libPIClong.so", &["-fPIC", "-mlongcall"]),
        ("libnoplt.so", &["-fPIC", "-fno-plt"]),
    ] {
        let mut args = flags.to_vec();
        args.extend(["-O2", "-shared", "lib.c", "-o", lib]);
        t.cc(&args);
        for (exe, mode) in [
            ("long-nopie", &["-fno-pic", "-mlongcall", "-no-pie"][..]),
            ("long-pie", &["-fPIE", "-mlongcall", "-pie"]),
            ("pie", &["-fPIE", "-pie"]),
            // PIC code in a fixed-position executable: its slot is
            // absolute, and the `addis` from r30 becomes a `lis`.
            ("pic-noplt-nopie", &["-fpic", "-fno-plt", "-no-pie"]),
            ("pic-long-nopie", &["-fpic", "-mlongcall", "-no-pie"]),
            ("PIC-noplt-nopie", &["-fPIC", "-fno-plt", "-no-pie"]),
        ] {
            let mut args = mode.to_vec();
            args.extend(["-O2", "main.c", lib, "-o", exe]);
            t.cc(&args);
            t.expect(exe, "lib 103\n");
        }
    }
    // Statically: IFUNCs through `.iplt` stubs and `.rela.iplt`.
    t.cc(&["-O2", "-fno-pic", "-mlongcall", "-c", "main.c"]);
    t.cc(&["-O2", "-fPIC", "-mlongcall", "-c", "lib.c"]);
    t.cc(&["-static", "main.o", "lib.o", "-o", "static"]);
    t.expect("static", "lib 103\n");
    assert!(t.readelf(&["-r"], "static").contains("R_PPC_IRELATIVE"));
    t.cc(&[
        "-O2",
        "-fpic",
        "-fno-plt",
        "-c",
        "main.c",
        "-o",
        "main_pic.o",
    ]);
    t.cc(&["-static", "main_pic.o", "lib.o", "-o", "static_pic"]);
    t.expect("static_pic", "lib 103\n");
}

#[test]
fn far_calls_go_through_thunks() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "main.c",
        "#include <stdio.h>\nint far_func(int);\nint near_back(int x) { return x * 2; }\n\
         int main(void) { printf(\"far %d\\n\", far_func(20)); return 0; }\n",
    );
    t.write(
        "far.c",
        "#include <stdio.h>\nint near_back(int);\n\
         int far_func(int x) { printf(\"in far\\n\"); return near_back(x) + 2; }\n",
    );
    // 40 MiB of code between the callers and their callees: a `bl` reaches
    // 32 MiB, so every call across it needs a thunk, including those to
    // PLT entries.
    t.write(
        "pad.s",
        ".section .text.pad,\"ax\",@progbits\n.space 40*1024*1024\n",
    );
    let want = "in far\nfar 42\n";
    t.cc(&["-O2", "-fno-pic", "-c", "main.c", "far.c", "pad.s"]);
    for mode in ["-no-pie", "-static"] {
        let exe = format!("far{mode}");
        t.cc(&[mode, "main.o", "pad.o", "far.o", "-o", &exe]);
        t.expect(&exe, want);
    }
    t.cc(&["-O2", "-fPIC", "-c", "main.c", "far.c"]);
    t.cc(&["-pie", "main.o", "pad.o", "far.o", "-o", "far-pie"]);
    t.expect("far-pie", want);
    // In a library, `near_back` may be interposed: its thunk leads to the
    // PLT entry.
    t.cc(&["-shared", "main.o", "pad.o", "far.o", "-o", "libfar.so"]);
    t.write(
        "use.c",
        "#include <stdio.h>\nint far_func(int);\n\
         int main(void) { printf(\"far %d\\n\", far_func(20)); return 0; }\n",
    );
    t.cc(&["-O2", "use.c", "-L.", "-lfar", "-o", "use"]);
    t.expect("use", want);
}

#[test]
fn object_attributes_merge_and_unsupported_forms_are_refused_by_name() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "f.c",
        "double half(double x) { return x / 2; }\nint main(void) { return half(2.0) != 1.0; }\n",
    );
    t.cc(&["-O2", "-c", "f.c"]);
    t.cc(&["-static", "f.o", "-o", "static"]);
    // One merged "gnu" subsection, where concatenation would leave dozens.
    let attributes = t.readelf(&["-A"], "static");
    assert_eq!(attributes.matches("Attribute Section: gnu").count(), 1);
    assert!(attributes.contains("hard float"), "{attributes}");
    // Hard-float and soft-float code pass doubles in different registers.
    t.cc(&["-O2", "-msoft-float", "-c", "f.c", "-o", "soft.o"]);
    t.write("g.c", "double g(double x) { return x; }\n");
    t.cc(&["-O2", "-c", "g.c"]);
    let error = t.fails(&["soft.o", "g.o", "-o", "mixed"]);
    assert!(error.contains("floating-point ABI"), "{error}");
    // `-mbss-plt` PIC code calls a `blrl` at `_GLOBAL_OFFSET_TABLE_ - 4`.
    t.write("v.c", "extern int v;\nint get(void) { return v; }\n");
    t.cc(&["-O2", "-fpic", "-mbss-plt", "-c", "v.c", "-o", "bss.o"]);
    let error = t.fails(&["-shared", "bss.o", "-o", "libbss.so"]);
    assert!(error.contains("-mbss-plt"), "{error}");
    let error = t.fails(&["-Wl,--bss-plt", "f.o", "-o", "bss"]);
    assert!(error.contains("--bss-plt is not implemented"), "{error}");
    // Small data (`-msdata`): mold refuses SDAREL16 too.
    t.write(
        "s.c",
        "int small = 1;\nint main(void) { return small - 1; }\n",
    );
    t.cc(&["-O2", "-msdata=sysv", "-c", "s.c"]);
    let error = t.fails(&["s.o", "-o", "sdata"]);
    assert!(error.contains("R_PPC_SDAREL16"), "{error}");
}

/// A `-fPIC` object's `R_PPC_PLTREL24` addend is r30's offset into its own
/// `.got2`; a relocatable link that merges two objects' `.got2` moves the
/// second's, and the addend with it, as GNU ld does. GNU ld then builds the
/// PLT call stubs of a library from that addend.
#[test]
fn relocatable_links_rebase_pltrel24_got2_addends() {
    let Some(t) = setup() else {
        return;
    };
    t.write("lib.c", "int libfn(int x) { return x * 2; }\n");
    t.write(
        "m1.c",
        "#include <stdio.h>\nextern int libfn(int); int f2(int);\n\
         const char *p1[] = {\"a\", \"b\", \"c\"};\n\
         int f1(int x) { printf(\"%s\\n\", p1[x]); return libfn(x) + f2(x); }\n",
    );
    t.write(
        "m2.c",
        "#include <stdio.h>\nextern int libfn(int);\n\
         static const char *p2[] = {\"m2a\", \"m2b\", \"m2c\", \"m2d\"};\n\
         int f2(int x) { puts(p2[x]); return libfn(x + 1); }\n",
    );
    t.write(
        "main.c",
        "#include <stdio.h>\nint f1(int);\n\
         int main(void) { printf(\"%d\\n\", f1(2)); return 0; }\n",
    );
    t.gnu(&["-O2", "-fPIC", "-shared", "lib.c", "-o", "libml.so"]);
    t.gnu(&["-O2", "-fPIC", "-c", "m1.c", "m2.c"]);
    t.bald_ok(&["-r", "m1.o", "m2.o", "-o", "both.o"]);
    t.gnu(&[
        "-shared",
        "both.o",
        "-L.",
        "-l:libml.so",
        "-o",
        "libboth.so",
    ]);
    t.gnu(&[
        "-O2",
        "main.c",
        "-L.",
        "-l:libboth.so",
        "-l:libml.so",
        "-o",
        "main",
    ]);
    t.expect("main", "c\nm2c\n10\n");
}

/// `R_PPC_ADDR16` takes what GNU ld lets it: a signed immediate in code,
/// an unsigned one for `ori` (and `andi.`, `xori`), either for `cmpli`,
/// and a halfword that may wrap in data.
#[test]
fn addr16_ranges_follow_the_instruction() {
    let Some(t) = setup() else {
        return;
    };
    for (name, field) in [
        ("li", "li 3, big"),
        ("ori", "ori 3, 3, big"),
        ("cmpli", "cmpli 0, 0, 3, big"),
        ("data", ".data\n.short big"),
    ] {
        t.write(
            &format!("{name}.s"),
            &format!(".text\n.globl f\nf: blr\n{field}\n"),
        );
        t.cc(&["-c", &format!("{name}.s"), "-o", &format!("{name}.o")]);
        for (value, li, ori, cmpli, data) in [
            ("0x7fff", true, true, true, true),
            ("0x8000", false, true, true, true),
            ("0xffff", false, true, true, true),
            ("0x10000", false, false, false, false),
            ("0xffff8000", true, false, true, true),
            ("0xffff7fff", false, false, true, true),
            ("0xfffeffff", false, false, false, false),
        ] {
            let want = match name {
                "li" => li,
                "ori" => ori,
                "cmpli" => cmpli,
                _ => data,
            };
            let defsym = format!("--defsym=big={value}");
            let out = t.bald(&["-e", "f", &defsym, &format!("{name}.o"), "-o", "out"]);
            assert_eq!(
                out.status.success(),
                want,
                "{name} {value}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// GNU ld's own default scripts, given back with -T: they describe `.got`
/// and `.plt` twice as `SPECIAL`, once per PLT ABI, and ld keeps the
/// secure-PLT pair. bald's PLT sections take GNU's names, so the stubs
/// (`.glink`) land in `.text` and `.plt` holds writable slots.
#[test]
fn gnu_default_scripts_with_special_sections_link() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", &hello());
    for (exe, mode, flags) in [
        ("script-nopie", "-no-pie", &["--verbose"][..]),
        ("script-pie", "-pie", &["--verbose", "-pie"][..]),
        (
            "script-now",
            "-pie",
            &["--verbose", "-pie", "-z", "now"][..],
        ),
    ] {
        let verbose = t.tool("ld", flags);
        let text = String::from_utf8_lossy(&verbose.stdout);
        let script: Vec<&str> = text
            .lines()
            .skip_while(|line| !line.starts_with("======"))
            .skip(1)
            .take_while(|line| !line.starts_with("======"))
            .collect();
        assert!(script.iter().any(|line| line.contains("SPECIAL")));
        let path = t.write(&format!("{exe}.ld"), &script.join("\n"));
        let script_arg = format!("-Wl,-T,{}", path.display());
        let mut args = vec![
            mode,
            "-fPIE",
            "-O2",
            "hello.c",
            "-o",
            exe,
            script_arg.as_str(),
        ];
        if exe == "script-now" {
            args.push("-Wl,-z,now");
        }
        t.cc(&args);
        t.expect(exe, "ppc32 ok 41 1\n");
        let sections = t.readelf(&["-S", "-W"], exe);
        let plt = sections
            .lines()
            .find(|line| line.contains(" .plt "))
            .unwrap_or_else(|| panic!("{exe}: no .plt\n{sections}"));
        assert!(plt.contains(" WA "), "{exe}: {plt}");
        assert!(
            !sections.contains(" .glink "),
            "{exe}: .glink belongs in .text"
        );
    }
}

/// R_PPC_ADDR30 is `word30 = (S + A - P) >> 2` (SysV PPC ABI): PC-relative
/// despite its name, keeping the word's low two bits, so a shared library
/// needs no dynamic relocation for it.
#[test]
fn addr30_is_pc_relative_and_keeps_the_low_bits() {
    use bald_test_support_base::elf_tools::{available, read_at_va, readelf_stdout, sym_addr};
    use std::process::Command;
    if !available("clang") || !available("llvm-nm") {
        eprintln!("skipping: clang or llvm-nm not available");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("a.s");
    std::fs::write(
        &source,
        ".text\n.globl _start\n_start: blr\n.data\n.globl word\nword: .long 3\n\
         .reloc word, R_PPC_ADDR30, target\n.long 0\ntarget: .long 0\n",
    )
    .unwrap();
    let object = dir.path().join("a.o");
    let status = Command::new("clang")
        .args(["--target=powerpc-linux-gnu", "-c"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .unwrap();
    assert!(status.success());
    for flags in [&["-e", "_start"][..], &["-shared"]] {
        let image = dir.path().join("out");
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-m", "elf32ppc"])
            .args(flags)
            .arg(&object)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // `target` is 8 bytes past `word`: 8 >> 2 in bits 31:2, and the
        // original low bits (3).
        let word = read_at_va(&image, sym_addr(&image, "word"), 4);
        assert_eq!(word, [0, 0, 0, 0x0b], "{flags:?}");
        assert!(!readelf_stdout(&["-rW"], &image).contains("R_PPC_"));
    }
}
