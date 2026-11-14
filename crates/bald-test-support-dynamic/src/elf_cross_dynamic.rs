use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::elf_core::{TestDir, output_ok};
use crate::elf_libc::bald_as_ld;
use crate::elf_tools::available;
use bald_test_support_base::cross::sysroot_path;

/// `<prefix>g++`, when it and the emulator (if one is named) are installed.
fn cross_gxx(prefix: &str, qemu: &str) -> Option<String> {
    let gxx = format!("{prefix}g++");
    if !available(&gxx) {
        eprintln!("skipping: {gxx} not available");
        return None;
    }
    if !qemu.is_empty() && !available(qemu) {
        eprintln!("skipping: {qemu} not available");
        return None;
    }
    Some(gxx)
}

/// Write `source` to `src_name` and build it into `output` with `gxx`, bald
/// standing in as `ld`: `gxx -B<bdir> <flags> -o <output> <source> <libs>`.
fn cross_build(
    t: &TestDir,
    gxx: &str,
    bdir: &Path,
    (src_name, source): (&str, &str),
    output: &str,
    flags: &[&str],
    libs: &[&str],
) -> PathBuf {
    let src = t.path(src_name);
    std::fs::write(&src, source).unwrap();
    let out = t.path(output);
    output_ok(
        Command::new(gxx).arg(format!("-B{}", bdir.display())).args(flags).arg("-o").arg(&out).arg(&src).args(libs),
        &format!("{gxx} {output}"),
    );
    out
}

/// `-L<dir> -l<name> -Wl,-rpath,<dir>`
fn lib_args(dir: &Path, name: &str) -> [String; 3] {
    [format!("-L{}", dir.display()), format!("-l{name}"), format!("-Wl,-rpath,{}", dir.display())]
}

/// Run `exe` natively, or under `qemu` with the guest sysroot, with
/// `LD_LIBRARY_PATH` set to `lib_dir`.
fn run_emulated(qemu: &str, sysroot: &str, exe: &Path, lib_dir: &Path) -> Output {
    let mut command = if qemu.is_empty() {
        Command::new(exe)
    } else {
        let mut command = Command::new(qemu);
        command.env("QEMU_LD_PREFIX", sysroot_path(sysroot)).arg(exe);
        command
    };
    command.env("LD_LIBRARY_PATH", lib_dir).output().expect("run linked program")
}

/// A C++ program that throws across a recursive call and catches by reference —
/// exercises the full unwinder: `.eh_frame` CFI, the `.eh_frame_hdr` search
/// table, the personality routine, and the `.gcc_except_table` LSDA (whose
/// typeinfo/personality pointers, on a PIE, resolve through `DW.ref.*` data
/// slots that need symbolic dynamic relocations against libstdc++).
pub const EXC_CPP: &str = include_str!("fixtures/exc_cpp.cpp");

/// Cross-compile EXC_CPP with `<prefix>g++` using bald as `ld`, then run the
/// PIE under qemu-user. Skips cleanly when the cross toolchain or emulator is
/// absent. Covers the aarch64/riscv64 unwinder paths that x86-64 does not: the
/// symbolic `R_AARCH64_ABS64` / `R_RISCV_*` dynamic relocations for the
/// `DW.ref.*` exception slots, and (riscv64) the `R_RISCV_SET_ULEB128` /
/// `R_RISCV_SUB_ULEB128` label differences in `.gcc_except_table`.
pub fn cross_cxx_exceptions(prefix: &str, qemu: &str, sysroot: &str) {
    let Some(gxx) = cross_gxx(prefix, qemu) else {
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let exe = cross_build(&t, &gxx, &bdir, ("exc.cpp", EXC_CPP), "exc.out", &["-O2"], &[]);
    let res = run_emulated(qemu, sysroot, &exe, t.dir.path());
    assert_eq!(String::from_utf8_lossy(&res.stdout), "score=3\n", "stderr:\n{}", String::from_utf8_lossy(&res.stderr));
    assert_eq!(res.status.code(), Some(0), "C++ exceptions should be caught, not terminate");
}

/// A polymorphic type whose vtable/typeinfo live in a shared library, used
/// across the DSO boundary (a virtual call, a `dynamic_cast`, and an exception
/// thrown from the library and caught in the executable). The library link is
/// what this exercises: the vtable is a preemptible vague-linkage export, so
/// its own GOT slot (the constructor loads the vtable address through it) needs
/// a GLOB_DAT — a locally-defined-but-preemptible symbol, not a plain import.
pub const DSO_LIB_CPP: &str = include_str!("fixtures/dso_lib_cpp.cpp");

pub const DSO_MAIN_CPP: &str = include_str!("fixtures/dso_main_cpp.cpp");

/// Build a C++ shared library and an executable that uses its polymorphic type
/// across the DSO boundary, both linked by bald, then run under an emulator
/// (native when `prefix`/`qemu` are empty). Skips when tools are missing.
pub fn cross_dso_polymorphism(prefix: &str, qemu: &str, sysroot: &str) {
    let Some(gxx) = cross_gxx(prefix, qemu) else {
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    cross_build(&t, &gxx, &bdir, ("dsolib.cpp", DSO_LIB_CPP), "libdso.so", &["-O2", "-fPIC", "-shared"], &[]);
    let exe = cross_build(
        &t,
        &gxx,
        &bdir,
        ("dsomain.cpp", DSO_MAIN_CPP),
        "dso.out",
        &["-O2"],
        &lib_args(dir, "dso").each_ref().map(String::as_str),
    );
    let res = run_emulated(qemu, sysroot, &exe, dir);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "score=3\n",
        "cross-DSO virtual call / dynamic_cast / throw failed; stderr:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.status.code(), Some(0));
}

/// A shared library whose `compute` calls its own exported `helper`. Under
/// default (non-`-Bsymbolic`) ELF semantics that call is preemptible, so an
/// `LD_PRELOAD` must be able to redirect it: the intra-DSO call has to route
/// through `helper`'s PLT entry, not bind straight to the local definition.
/// This is what verifies the CALL26 / CALL_PLT scan+apply keyed on
/// interposable_gidx (a preemptible export, not just a cross-DSO import).
pub fn interpose_intra_dso_call(prefix: &str, qemu: &str, sysroot: &str) {
    let Some(gxx) = cross_gxx(prefix, qemu) else {
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    let shared = ["-O2", "-fPIC", "-shared"];
    cross_build(
        &t,
        &gxx,
        &bdir,
        (
            "ilib.cpp",
            "extern \"C\" int helper(int x){ return x + 1; }\n\
             extern \"C\" int compute(int x){ return helper(x) * 10; }\n",
        ),
        "libimain.so",
        &shared,
        &[],
    );
    let pre = cross_build(
        &t,
        &gxx,
        &bdir,
        ("ipre.cpp", "extern \"C\" int helper(int x){ return x + 1000; }\n"),
        "libipre.so",
        &shared,
        &[],
    );
    let exe = cross_build(
        &t,
        &gxx,
        &bdir,
        (
            "imain.cpp",
            "#include <cstdio>\nextern \"C\" int compute(int);\n\
             int main(){ printf(\"r=%d\\n\", compute(5)); return 0; }\n",
        ),
        "imain.out",
        &["-O2"],
        &lib_args(dir, "imain").each_ref().map(String::as_str),
    );

    let run = |preload: bool| -> String {
        let mut cmd = if qemu.is_empty() {
            Command::new(&exe)
        } else {
            let mut c = Command::new(qemu);
            c.env("QEMU_LD_PREFIX", sysroot_path(sysroot)).arg(&exe);
            c
        };
        cmd.env("LD_LIBRARY_PATH", dir);
        if preload {
            // qemu-user forwards the guest env; a host LD_PRELOAD would target
            // the emulator, so pass it through QEMU_SET_ENV for the cross runs.
            if qemu.is_empty() {
                cmd.env("LD_PRELOAD", &pre);
            } else {
                cmd.env("QEMU_SET_ENV", format!("LD_PRELOAD={}", pre.display()));
            }
        }
        String::from_utf8_lossy(&cmd.output().expect("run").stdout).into_owned()
    };
    // helper(5)=6 -> compute=60; interposed helper(5)=1005 -> compute=10050.
    assert_eq!(run(false), "r=60\n", "baseline call");
    assert_eq!(run(true), "r=10050\n", "intra-DSO call was not interposable (bound directly)");
}

/// A non-PIE (`-no-pie`) executable dynamically linked against a shared library,
/// exercising lazy PLT binding and a copy relocation (reading the library's
/// exported data). The RELRO region must stop before `.got.plt` under lazy
/// binding, or the loader's first lazy PLT write faults on a read-only page —
/// which happens if a stray RELRO section (`.preinit_array`) is ordered after
/// `.got.plt`, stretching RELRO across it.
pub fn nopie_dynamic_lazy_binding(prefix: &str, qemu: &str, sysroot: &str) {
    let Some(gxx) = cross_gxx(prefix, qemu) else {
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    cross_build(
        &t,
        &gxx,
        &bdir,
        ("nplib.cpp", "extern \"C\" { int shared_val = 42; int add(int a,int b){ return a+b; } }\n"),
        "libnp.so",
        &["-O2", "-fPIC", "-shared"],
        &[],
    );
    let exe = cross_build(
        &t,
        &gxx,
        &bdir,
        (
            "npmain.cpp",
            "#include <cstdio>\nextern \"C\" { extern int shared_val; int add(int,int); }\n\
             int main(){ int r = add(shared_val, 58); printf(\"r=%d\\n\", r); return r==100?0:1; }\n",
        ),
        "np.out",
        &["-O2", "-no-pie"],
        &lib_args(dir, "np").each_ref().map(String::as_str),
    );
    let res = run_emulated(qemu, sysroot, &exe, dir);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "r=100\n",
        "non-PIE lazy binding / copy-reloc failed; stderr:\n{}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(res.status.code(), Some(0));
}

/// `--gc-sections` keeps an executable's definitions that only a shared
/// library references: the loader binds the library's `hook` and `exe_var`
/// to them although no executable relocation reaches their sections.
pub fn gc_keeps_definitions_dsos_reference(prefix: &str, qemu: &str, sysroot: &str) {
    let Some(gxx) = cross_gxx(prefix, qemu) else {
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    cross_build(
        &t,
        &gxx,
        &bdir,
        (
            "glib.cpp",
            "extern \"C\" int hook(void); extern \"C\" int exe_var;\n\
             extern \"C\" int call_hook(void){ return hook() + exe_var; }\n",
        ),
        "libgclib.so",
        &["-O2", "-fPIC", "-shared"],
        &[],
    );
    let exe = cross_build(
        &t,
        &gxx,
        &bdir,
        (
            "gmain.cpp",
            "#include <cstdio>\nextern \"C\" int call_hook(void);\n\
             extern \"C\" int hook(void){ return 40; }\n\
             extern \"C\" { int exe_var = 2; }\n\
             int main(){ printf(\"r=%d\\n\", call_hook()); return 0; }\n",
        ),
        "gmain.out",
        &["-O2", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections"],
        &lib_args(dir, "gclib").each_ref().map(String::as_str),
    );
    let out = run_emulated(qemu, sysroot, &exe, dir);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "r=42\n", "{prefix}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Writable protected-function pointers follow each frontend's binding policy.
/// GNU AArch64, ARM, RISC-V and s390x permit distinct non-PIC canonical
/// addresses; AArch64 and RISC-V warn, while LLD keeps their pointers equal. Read-only
/// storage has additional target-specific constraints. The sources are C and
/// C++ alike: targets without a cross g++ use gcc.
pub fn protected_function_pointer_in_writable_data(prefix: &str, qemu: &str, sysroot: &str) {
    let gxx = format!("{prefix}g++");
    let cc = if available(&gxx) { gxx } else { format!("{prefix}gcc") };
    if !available(&cc) || !qemu.is_empty() && !available(qemu) {
        eprintln!("skipping: {cc} or {qemu} not available");
        return;
    }
    let absolute_calls = prefix.starts_with("m68k") || prefix.starts_with("sh4");
    let gnu_canonical = prefix.starts_with("aarch64") || prefix.starts_with("riscv");
    let gnu_entry_differs = ["aarch64", "arm-", "riscv", "s390x"].iter().any(|target| prefix.starts_with(target));
    let accepts_canonical = ["arm-", "riscv", "s390x", "sparc64"].iter().any(|target| prefix.starts_with(target));
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path();
    const C: &str = "#ifdef __cplusplus\nextern \"C\" {\n#endif\n";
    const END: &str = "#ifdef __cplusplus\n}\n#endif\n";
    cross_build(
        &t,
        &cc,
        &bdir,
        (
            "plib.c",
            &format!(
                "{C}__attribute__((visibility(\"protected\"))) int pfun(void){{ return 42; }}\n\
                 int ext(void){{ return 7; }}\n\
                 void *lib_addr(void){{ return (void *)pfun; }}\n{END}"
            ),
        ),
        "libplib.so",
        &["-O2", "-fPIC", "-shared"],
        &[],
    );
    let main = format!(
        "#include <stdio.h>\n{C}int pfun(void); int ext(void); void *lib_addr(void);\n{END}\
         void *ptr = (void *)pfun;\n\
         void *const rext = (void *)ext;\n\
         int main(){{ printf(\"%d %d %d\\n\", ptr == lib_addr(), pfun(),\n\
         ((int (*)(void))rext)()); return 0; }}\n"
    );
    let libs = lib_args(dir, "plib");
    let libs = libs.each_ref().map(String::as_str);
    for flags in [["-O2", "-no-pie", "-fno-pie"], ["-O2", "-pie", "-fPIE"]] {
        for lld in [false, true] {
            if lld && !gnu_canonical {
                continue;
            }
            let mut options = flags.to_vec();
            options.push(if lld { "-Wl,--personality=lld" } else { "-Wl,--personality=gnu" });
            let exe = cross_build(&t, &cc, &bdir, ("pmain.c", &main), "pmain.out", &options, &libs);
            let out = run_emulated(qemu, sysroot, &exe, dir);
            assert!(out.status.success(), "{prefix} {options:?}: {out:?}");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let expected = if gnu_entry_differs && !lld && flags[1] == "-no-pie" {
                if gnu_canonical {
                    assert!(
                        String::from_utf8_lossy(&out.stderr).contains("direct reference to protected function `pfun'"),
                        "{prefix}: {out:?}"
                    );
                }
                "0 42 7\n"
            } else if absolute_calls && flags[1] == "-no-pie" {
                // These GNU backends' absolute call words require a canonical entry.
                stdout.strip_suffix(" 42 7\n").map_or("", |_| &stdout)
            } else {
                "1 42 7\n"
            };
            assert_eq!(stdout, expected, "{prefix} {options:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    // Require read-only storage: some GNU target defaults permit DT_TEXTREL.
    let src = t.path("ro.c");
    std::fs::write(
        &src,
        format!(
            "{C}int pfun(void);\n{END}\
             void *const rp = (void *)pfun;\nint main(){{ return rp == 0; }}\n"
        ),
    )
    .unwrap();
    let refused = Command::new(&cc)
        .arg(format!("-B{}", bdir.display()))
        .args(["-O0", "-no-pie", "-fno-pie", "-Wl,-z,text", "-o"])
        .arg(t.path("ro.out"))
        .arg(&src)
        .args(libs)
        .output()
        .unwrap();
    // GNU ld, the reference where lld has no port, takes it with a warning
    // on m68k and SH-4, whose non-PIC calls are absolute words too.
    let stderr = String::from_utf8_lossy(&refused.stderr);
    if absolute_calls {
        assert!(
            refused.status.success() && stderr.contains("direct reference to protected function `pfun'"),
            "{prefix}: {refused:?}"
        );
    } else if accepts_canonical {
        // These GNU backends permit a canonical protected function address.
        assert!(refused.status.success(), "{prefix}: {refused:?}");
    } else {
        assert!(!refused.status.success() && stderr.contains("cannot preempt symbol `pfun'"), "{prefix}: {refused:?}");
    }
}

pub fn local_dynamic_external_refused(t: &bald_test_support_base::cross::Cross, rtype: &str) {
    t.write("def.c", "__thread int c = 100;\n");
    t.write("ld.c", "extern __thread int c;\nint get(void) { return c; }\n");
    t.cc(&["-O2", "-fPIC", "-c", "def.c", "-o", "def.o"]);
    t.cc(&["-O2", "-fPIC", "-ftls-model=local-dynamic", "-c", "ld.c", "-o", "ld.o"]);
    t.bald_ok(&["-shared", "def.o", "-o", "libdef.so"]);
    // A library may name an import, as GNU ld lets it.
    t.bald_ok(&["-shared", "ld.o", "-o", "libld.so"]);
    let refused = t.bald(&["-e", "get", "ld.o", "libdef.so", "-o", "exe"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && stderr.contains(&format!("unresolvable {rtype} relocation against symbol `c`")),
        "{stderr}"
    );
    t.bald_ok(&["-shared", "ld.o", "def.o", "-o", "libboth.so"]);
}
