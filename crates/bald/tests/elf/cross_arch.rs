#![cfg(not(windows))]

//! ELF end-to-end tests: cross arch.

use std::process::Command;

use bald_test_support_base::cross::sysroot_path;
use bald_test_support_base::elf_core::{TestDir, output_ok, run};
use bald_test_support_base::elf_tools::{available, clang_object, readelf, readelf_stdout};
use bald_test_support_dynamic::elf_cross_dynamic::{
    EXC_CPP, cross_cxx_exceptions, cross_dso_polymorphism, gc_keeps_definitions_dsos_reference,
    interpose_intra_dso_call, nopie_dynamic_lazy_binding, protected_function_pointer_in_writable_data,
};
use bald_test_support_elf::elf_harness::{driver, write_file, x86_64_host};

/// A scenario's (toolchain prefix, qemu, sysroot); empty for the host.
type Target = [&'static str; 3];

const NATIVE: Target = ["", "", ""];
const AARCH64: Target = ["aarch64-linux-gnu-", "qemu-aarch64-static", "/usr/aarch64-linux-gnu"];
const RISCV64: Target = ["riscv64-linux-gnu-", "qemu-riscv64-static", "/usr/riscv64-linux-gnu"];
const ARM: Target = ["arm-linux-gnueabihf-", "qemu-arm-static", "/usr/arm-linux-gnueabihf"];
const S390X: Target = ["s390x-linux-gnu-", "qemu-s390x-static", "/usr/s390x-linux-gnu"];
const SPARC64: Target = ["sparc64-linux-gnu-", "qemu-sparc64-static", "/usr/sparc64-linux-gnu"];
const LOONGARCH64: Target = ["loongarch64-linux-gnu-", "qemu-loongarch64-static", "/usr/loongarch64-linux-gnu"];
const LOONGARCH64_GCC: &str = "loongarch64-linux-gnu-gcc-14";
const M68K: Target = ["m68k-linux-gnu-", "qemu-m68k-static", "/usr/m68k-linux-gnu"];
const SH4: Target = ["sh4-linux-gnu-", "qemu-sh4-static", "/usr/sh4-linux-gnu"];

fn on(target: Target, scenario: fn(&str, &str, &str)) {
    if !x86_64_host() {
        return;
    }
    let [prefix, qemu, sysroot] = target;
    scenario(prefix, qemu, sysroot);
}

#[test]
fn cxx_exceptions_unwind_and_catch_native() {
    if !x86_64_host() {
        return;
    }
    if !available("g++") {
        eprintln!("skipping: g++ not available");
        return;
    }
    let t = TestDir::new();
    let src = write_file(&t, "exc.cpp", EXC_CPP);
    let exe = t.path("exc.out");
    output_ok(driver(&t, "g++").args(["-O2", "-o"]).arg(&exe).arg(&src), "g++ -> bald link");
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "score=3\n");
    assert_eq!(res.status.code(), Some(0), "C++ exceptions should be caught, not terminate");
}

#[test]
fn cxx_exceptions_unwind_and_catch_aarch64() {
    on(AARCH64, cross_cxx_exceptions);
}

#[test]
fn cross_dso_polymorphism_native() {
    on(NATIVE, cross_dso_polymorphism);
}

#[test]
fn cross_dso_polymorphism_aarch64() {
    on(AARCH64, cross_dso_polymorphism);
}

#[test]
fn cross_dso_polymorphism_riscv64() {
    on(RISCV64, cross_dso_polymorphism);
}

#[test]
fn interpose_intra_dso_call_native() {
    on(NATIVE, interpose_intra_dso_call);
}

#[test]
fn interpose_intra_dso_call_aarch64() {
    on(AARCH64, interpose_intra_dso_call);
}

#[test]
fn interpose_intra_dso_call_riscv64() {
    on(RISCV64, interpose_intra_dso_call);
}

/// Under lazy binding the JUMP_SLOT cells in `.got.plt` stay outside RELRO,
/// even when a `.preinit_array` is present (riscv64's crt has one; x86-64's
/// does not, so this test adds it).
#[test]
fn preinit_array_does_not_drag_got_plt_into_relro() {
    if !x86_64_host() {
        return;
    }
    if !available("cc") || !available(readelf()) {
        eprintln!("skipping: cc or readelf not available");
        return;
    }
    let t = TestDir::new();
    // A libc call so a .got.plt exists; -no-pie for lazy binding.
    let src = write_file(
        &t,
        "pre.c",
        "#include <stdio.h>\n\
         static void pre(void){}\n\
         __attribute__((section(\".preinit_array\"),used)) static void(*pp)(void)=pre;\n\
         int main(void){ printf(\"ok\\n\"); return 0; }\n",
    );
    let exe = t.path("pre.out");
    output_ok(driver(&t, "cc").args(["-no-pie", "-o"]).arg(&exe).arg(&src), "cc -no-pie link");

    let (gotplt, gotplt_size) = readelf_stdout(&["-SW"], &exe)
        .lines()
        .find(|l| l.contains(".got.plt"))
        .and_then(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            let i = c.iter().position(|s| *s == ".got.plt")?;
            Some((u64::from_str_radix(c.get(i + 2)?, 16).ok()?, u64::from_str_radix(c.get(i + 4)?, 16).ok()?))
        })
        .expect("no .got.plt in output");

    let segs = readelf_stdout(&["-lW"], &exe);
    let relro = segs.lines().find(|l| l.contains("GNU_RELRO")).expect("no GNU_RELRO segment");
    let c: Vec<&str> = relro.split_whitespace().collect();
    // GNU_RELRO Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align
    let vaddr = u64::from_str_radix(c[2].trim_start_matches("0x"), 16).unwrap();
    let memsz = u64::from_str_radix(c[5].trim_start_matches("0x"), 16).unwrap();
    // The ABI's reserved GOTPLT prefix may be read-only after startup;
    // GNU ld deliberately puts it in RELRO. Check the actual loader writes.
    let relocs = readelf_stdout(&["-rW"], &exe);
    let slots: Vec<_> = relocs
        .lines()
        .filter(|line| line.contains("JUMP_SLOT"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    assert!(!slots.is_empty(), "no lazy PLT binding slots: {relocs}");
    for slot in slots {
        assert!(slot >= gotplt && slot + 8 <= gotplt + gotplt_size, "JUMP_SLOT is outside .got.plt");
        assert!(
            slot + 8 <= vaddr || slot >= vaddr + memsz,
            "JUMP_SLOT ({slot:#x}) is inside RELRO [{vaddr:#x}, {:#x}); lazy PLT writes would fault",
            vaddr + memsz
        );
    }
}

#[test]
fn nopie_dynamic_lazy_binding_native() {
    on(NATIVE, nopie_dynamic_lazy_binding);
}

#[test]
fn nopie_dynamic_lazy_binding_aarch64() {
    on(AARCH64, nopie_dynamic_lazy_binding);
}

#[test]
fn nopie_dynamic_lazy_binding_riscv64() {
    on(RISCV64, nopie_dynamic_lazy_binding);
}

#[test]
fn cxx_exceptions_unwind_and_catch_riscv64() {
    on(RISCV64, cross_cxx_exceptions);
}

#[test]
fn gc_keeps_definitions_dsos_reference_native() {
    on(NATIVE, gc_keeps_definitions_dsos_reference);
}

#[test]
fn gc_keeps_definitions_dsos_reference_aarch64() {
    on(AARCH64, gc_keeps_definitions_dsos_reference);
}

#[test]
fn gc_keeps_definitions_dsos_reference_riscv64() {
    on(RISCV64, gc_keeps_definitions_dsos_reference);
}

#[test]
fn protected_function_pointer_in_writable_data_native() {
    on(NATIVE, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_aarch64() {
    on(AARCH64, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_riscv64() {
    on(RISCV64, protected_function_pointer_in_writable_data);
}

#[test]
fn protected_function_pointer_in_writable_data_other_targets() {
    for target in [ARM, S390X, SPARC64, M68K, SH4] {
        on(target, protected_function_pointer_in_writable_data);
    }
}

/// An executable's pointer in writable data to a library's object is a
/// symbolic dynamic relocation, as in lld and GNU ld, not a copy: so a
/// protected object, which cannot be copied, and one without a size are
/// fine, and the pointer is the library's own.
#[test]
fn data_pointers_in_writable_data_are_bound_by_name() {
    if !x86_64_host() {
        return;
    }
    // Some x86-64 kernels cannot execute i386 code even with multilib installed.
    let i386_qemu = std::env::var("BALD_TEST_I386_QEMU").unwrap_or_default();
    let i386_sysroot = std::env::var("BALD_TEST_I386_SYSROOT").unwrap_or_default();
    let targets: [(&[&str], &str, &str); 7] = [
        (&["gcc"], "", ""),
        (&["gcc", "-m32"], i386_qemu.as_str(), i386_sysroot.as_str()),
        (&["aarch64-linux-gnu-gcc"], AARCH64[1], AARCH64[2]),
        (&["riscv64-linux-gnu-gcc"], RISCV64[1], RISCV64[2]),
        (&["arm-linux-gnueabihf-gcc"], ARM[1], ARM[2]),
        (&["s390x-linux-gnu-gcc"], S390X[1], S390X[2]),
        (&[LOONGARCH64_GCC], LOONGARCH64[1], LOONGARCH64[2]),
    ];
    for (cc, mut qemu, sysroot) in targets {
        if !available(cc[0]) || !qemu.is_empty() && !available(qemu) {
            eprintln!("skipping {cc:?}: compiler or qemu not available");
            continue;
        }
        let t = TestDir::new();
        if cc == ["gcc", "-m32"] {
            write_file(&t, "multilib.c", "int main(void) { return 0; }\n");
            let probe = Command::new("gcc")
                .args(["-m32", "multilib.c", "-o", "multilib"])
                .current_dir(t.dir.path())
                .output()
                .unwrap();
            if !probe.status.success() {
                eprintln!("skipping gcc -m32: reference multilib startup objects/libraries unavailable");
                continue;
            }
            if qemu.is_empty() {
                match Command::new(t.path("multilib")).output() {
                    Ok(out) => assert!(out.status.success(), "reference i386 startup failed: {out:?}"),
                    Err(error) if error.raw_os_error() == Some(8) => {
                        if !available("qemu-i386") {
                            eprintln!("skipping gcc -m32: kernel cannot execute i386 and qemu-i386 is unavailable");
                            continue;
                        }
                        qemu = "qemu-i386";
                    }
                    Err(error) => panic!("run reference i386 startup: {error}"),
                }
            }
        }
        let build = |args: &[&str]| {
            let mut command = driver(&t, cc[0]);
            command.current_dir(t.dir.path()).args(&cc[1..]).args(args);
            output_ok(&mut command, &format!("{cc:?} {args:?}"));
        };
        write_file(
            &t,
            "lib.c",
            "__attribute__((visibility(\"protected\"))) int pd = 42;\n\
             int *dso_pd(void) { return &pd; }\nint dv = 7;\n\
             __asm__(\".pushsection .data\\n.globl nosz\\n.type nosz, %object\\nnosz: .long 5\\n.popsection\");\n",
        );
        write_file(
            &t,
            "m.c",
            "#include <stdio.h>\nextern int pd, dv, nosz; int *dso_pd(void);\n\
             int *volatile p = &pd, *volatile q = &nosz, *volatile r = &dv;\n\
             int main(void) { printf(\"%d %d %d %d\\n\", *p, p == dso_pd(), *q, *r); return 0; }\n",
        );
        build(&["-O1", "-fPIC", "-shared", "lib.c", "-o", "libpd.so"]);
        for flags in [["-no-pie", "-fno-pie"], ["-pie", "-fPIE"]] {
            build(&[flags[0], flags[1], "-O1", "m.c", "-L.", "-lpd", "-o", "m"]);
            let out = run_cross(&t, qemu, sysroot);
            assert!(out.status.success(), "{cc:?} {flags:?}: {out:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "42 1 5 7\n",
                "{cc:?} {flags:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Whether the compiler driver finds its C startup files: `gcc -m32`
/// without the multilib packages prints the bare name back.
fn has_startup_files(cc: &[&str]) -> bool {
    std::process::Command::new(cc[0]).args(&cc[1..]).arg("-print-file-name=crti.o").output().is_ok_and(|out| {
        let path = String::from_utf8_lossy(&out.stdout);
        std::path::Path::new(path.trim()).is_absolute()
    })
}

/// Local-exec TLS reaches only the executable's own thread-locals: the
/// thread-pointer offset of one a shared library defines is the loader's
/// to choose. lld refuses it ("cannot be used against symbol"), and so
/// does bald on every target, rather than writing a wrong offset.
#[test]
fn local_exec_tls_against_a_library_thread_local_is_refused() {
    if !x86_64_host() {
        return;
    }
    let targets: [(&[&str], &str); 8] = [
        (&["gcc", "-m32"], "R_386_TLS_LE"),
        (&["aarch64-linux-gnu-gcc"], "R_AARCH64_TLSLE_ADD_TPREL_HI12"),
        (&["riscv64-linux-gnu-gcc"], "R_RISCV_TPREL_HI20"),
        (&["arm-linux-gnueabihf-gcc"], "R_ARM_TLS_LE32"),
        (&["s390x-linux-gnu-gcc"], "R_390_TLS_LE64"),
        (&["sparc64-linux-gnu-gcc"], "R_SPARC_TLS_LE_HIX22"),
        (&["m68k-linux-gnu-gcc"], "R_68K_TLS_LE32"),
        (&["sh4-linux-gnu-gcc"], "R_SH_TLS_LE_32"),
    ];
    for (cc, relocation) in targets {
        if !available(cc[0]) || !has_startup_files(cc) {
            eprintln!("skipping {cc:?}: not available");
            continue;
        }
        let t = TestDir::new();
        write_file(&t, "lib.c", "__thread int lib_tls = 11;\n");
        write_file(&t, "le.c", "extern __thread int lib_tls;\nint main(void) { return lib_tls; }\n");
        let mut command = driver(&t, cc[0]);
        command.current_dir(t.dir.path()).args(&cc[1..]).args(["-fPIC", "-shared", "lib.c", "-o", "libtl.so"]);
        output_ok(&mut command, &format!("{cc:?} libtl.so"));
        let out = driver(&t, cc[0])
            .current_dir(t.dir.path())
            .args(&cc[1..])
            .args(["-O1", "-ftls-model=local-exec", "-fno-pie", "-no-pie", "le.c", "./libtl.so"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success()
                && stderr.contains(&format!("relocation {relocation} cannot be used against symbol 'lib_tls'")),
            "{cc:?}: {stderr}"
        );
    }
}

/// A word in an executable's writable data naming a weak symbol nothing
/// defines is the loader's to fill, as lld and GNU ld leave it: it reads 0,
/// or a definition preloaded at run time. Each pointer is the program's only
/// reference to its symbol, on the targets whose scanners once missed it
/// (and panicked writing its record).
#[test]
fn weak_undefined_words_follow_target_runtime_binding_defaults() {
    if !x86_64_host() {
        return;
    }
    let targets: [(&str, &str, &str); 4] = [
        ("gcc", "", ""),
        ("aarch64-linux-gnu-gcc", AARCH64[1], AARCH64[2]),
        ("riscv64-linux-gnu-gcc", RISCV64[1], RISCV64[2]),
        (LOONGARCH64_GCC, LOONGARCH64[1], LOONGARCH64[2]),
    ];
    for (cc, qemu, sysroot) in targets {
        if !available(cc) || !qemu.is_empty() && !available(qemu) {
            eprintln!("skipping {cc}: compiler or qemu not available");
            continue;
        }
        let t = TestDir::new();
        let build = |args: &[&str]| build_cross(&t, cc, args);
        write_file(&t, "hook.c", "int hook = 42;\nint hookf(void) { return 5; }\n");
        write_file(
            &t,
            "m.c",
            "#include <stdio.h>\nextern int hook __attribute__((weak));\n\
             extern int hookf(void) __attribute__((weak));\n\
             int *p = &hook;\nint (*pf)(void) = hookf;\n\
             int main(void) { printf(\"%d %d\\n\", p ? *p : 0, pf ? pf() : 0); return 0; }\n",
        );
        build(&["-O1", "-fPIC", "-shared", "hook.c", "-o", "libhook.so"]);
        for flags in [["-no-pie", "-fno-pie"], ["-pie", "-fPIE"]] {
            build(&[flags[0], flags[1], "-O1", "m.c", "-o", "m"]);
            // GNU x86-64 settles these data-only references to zero in either
            // executable mode; AArch64, RISC-V and LoongArch do so for non-PIE images.
            let preloaded = if cc == "gcc"
                || flags[0] == "-no-pie"
                    && matches!(cc, "aarch64-linux-gnu-gcc" | "riscv64-linux-gnu-gcc" | LOONGARCH64_GCC)
            {
                "0 0\n"
            } else {
                "42 5\n"
            };
            for (preload, expected) in [(None, "0 0\n"), (Some(t.path("libhook.so")), preloaded)] {
                let mut command = if qemu.is_empty() {
                    std::process::Command::new(t.path("m"))
                } else {
                    let mut command = std::process::Command::new(qemu);
                    command.env("QEMU_LD_PREFIX", sysroot_path(sysroot)).arg(t.path("m"));
                    command
                };
                if let Some(library) = &preload {
                    command.env("LD_PRELOAD", library);
                }
                let out = command.output().unwrap();
                assert_eq!(
                    String::from_utf8_lossy(&out.stdout),
                    expected,
                    "{cc} {flags:?} {preload:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

/// A PIE that calls a library function and takes its address through the
/// GOT gets an ordinary PLT entry, not a canonical one, as from GNU ld and
/// lld: so a library binding the function to itself (-Bsymbolic) agrees
/// with the program on its address.
#[test]
fn called_and_got_addressed_imports_stay_the_librarys_in_a_pie() {
    if !x86_64_host() {
        return;
    }
    for (cc, qemu, sysroot) in [
        ("gcc", "", ""),
        ("aarch64-linux-gnu-gcc", AARCH64[1], AARCH64[2]),
        ("riscv64-linux-gnu-gcc", RISCV64[1], RISCV64[2]),
    ] {
        if !available(cc) || !qemu.is_empty() && !available(qemu) {
            eprintln!("skipping {cc}: compiler or qemu not available");
            continue;
        }
        let t = TestDir::new();
        let build = |args: &[&str]| build_cross(&t, cc, args);
        write_file(&t, "l.c", "int f(void) { return 1; }\nvoid *lf(void) { return (void *)f; }\n");
        write_file(
            &t,
            "m.c",
            "#include <stdio.h>\nextern int f(void); extern void *lf(void);\n\
             int main(void) { printf(\"%d %d\\n\", f(), (void *)f == lf()); return 0; }\n",
        );
        build(&["-O1", "-fPIC", "-shared", "-Wl,-Bsymbolic", "l.c", "-o", "libl.so"]);
        build(&["-O1", "-fPIE", "-pie", "m.c", "-L.", "-ll", "-o", "m"]);
        let out = run_cross(&t, qemu, sysroot);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "1 1\n", "{cc}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

fn run_cross(t: &TestDir, qemu: &str, sysroot: &str) -> std::process::Output {
    let mut command = if qemu.is_empty() {
        std::process::Command::new(t.path("m"))
    } else {
        let mut command = std::process::Command::new(qemu);
        // An empty target root must preserve the emulator's configured default.
        // In particular, the generic extracted-toolchain prefix is not an i386 sysroot.
        if !sysroot.is_empty() {
            let root = std::path::Path::new(sysroot);
            command.env("QEMU_LD_PREFIX", if root.exists() { root.to_path_buf() } else { sysroot_path(sysroot) });
        }
        command.arg(t.path("m"));
        command
    };
    command.env("LD_LIBRARY_PATH", t.dir.path()).output().unwrap()
}
fn build_cross(t: &TestDir, cc: &str, args: &[&str]) {
    output_ok(driver(t, cc).current_dir(t.dir.path()).args(args), &format!("{cc} {args:?}"));
}

/// Without `-dynamic-linker`, a dynamic executable names its own target's
/// glibc loader (by float ABI where glibc's name has one), not x86-64's.
#[test]
fn default_interpreter_follows_the_target() {
    if !x86_64_host() || !available("clang") || !available(readelf()) {
        return;
    }
    let t = TestDir::new();
    let lib_src = write_file(&t, "lib.c", "int f(void) { return 1; }\n");
    let main_src = write_file(&t, "main.c", "int f(void);\nint _start(void) { return f(); }\n");
    for (target, flags, interpreter) in [
        ("x86_64-linux-gnu", &[][..], "/lib64/ld-linux-x86-64.so.2"),
        ("i386-linux-gnu", &[], "/lib/ld-linux.so.2"),
        ("aarch64-linux-gnu", &[], "/lib/ld-linux-aarch64.so.1"),
        ("riscv64-linux-gnu", &[], "/lib/ld-linux-riscv64-lp64d.so.1"),
        ("riscv64-linux-gnu", &["-march=rv64imac", "-mabi=lp64"], "/lib/ld-linux-riscv64-lp64.so.1"),
        ("armv7a-linux-gnueabihf", &[], "/lib/ld-linux-armhf.so.3"),
        ("armv7a-linux-gnueabihf", &["-mfloat-abi=soft"], "/lib/ld-linux.so.3"),
        ("armv7a-linux-gnueabi", &[], "/lib/ld-linux.so.3"),
        ("powerpc64le-linux-gnu", &[], "/lib64/ld64.so.2"),
        ("powerpc64-linux-gnu", &[], "/lib64/ld64.so.1"),
        ("s390x-linux-gnu", &[], "/lib/ld64.so.1"),
        ("loongarch64-linux-gnu", &[], "/lib64/ld-linux-loongarch-lp64d.so.1"),
    ] {
        let compile = |src: &std::path::Path, out: &str| {
            let object = t.path(out);
            output_ok(
                std::process::Command::new("clang")
                    .arg(format!("--target={target}"))
                    .args(flags)
                    .args(["-fPIC", "-c"])
                    .arg(src)
                    .arg("-o")
                    .arg(&object),
                &format!("compile for {target}"),
            );
            object
        };
        let lib = t.path("libf.so");
        output_ok(
            std::process::Command::new(bald_test_support_base::bald_executable())
                .args(["-shared", "-o"])
                .arg(&lib)
                .arg(compile(&lib_src, "lib.o")),
            &format!("{target} library"),
        );
        let exe = t.path("exe");
        output_ok(
            std::process::Command::new(bald_test_support_base::bald_executable())
                .arg("-o")
                .arg(&exe)
                .arg(compile(&main_src, "main.o"))
                .arg(&lib),
            &format!("{target} executable"),
        );
        let headers = readelf_stdout(&["-lW"], &exe);
        assert!(headers.contains(&format!("interpreter: {interpreter}]")), "{target} {flags:?}:\n{headers}");
    }
}

#[test]
fn arm_merged_float_abi_preserves_explicit_and_static_interpreter_policy() {
    if !available("clang") || !available(readelf()) {
        return;
    }
    let t = TestDir::new();
    let flags = ["--target=armv7a-linux-gnueabihf", "-fPIC"];
    let main = clang_object(&t.path("arm-main.c"), "int f(void); int _start(void){return f();}", &flags);
    let provider = clang_object(&t.path("arm-provider.c"), "int f(void){return 1;}", &flags);
    let library = t.path("arm-provider.so");
    output_ok(
        std::process::Command::new(bald_test_support_base::bald_executable())
            .env("BALD_PERSONALITY", "gnu")
            .args(["--no-fork", "-shared", "-o"])
            .arg(&library)
            .arg(&provider),
        "ARM hard-float provider",
    );
    for (name, options, expected, static_output) in [
        ("auto", &[][..], Some("/lib/ld-linux-armhf.so.3"), false),
        ("explicit", &["--dynamic-linker=/custom/loader"], Some("/custom/loader"), false),
        ("none", &["--no-dynamic-linker"], None, false),
        ("static", &["-static"], None, true),
    ] {
        let image = t.path(name);
        output_ok(
            std::process::Command::new(bald_test_support_base::bald_executable())
                .env("BALD_PERSONALITY", "gnu")
                .args(["--no-fork", "-e", "_start", "-o"])
                .arg(&image)
                .args(options)
                .arg(&main)
                .arg(if static_output { &provider } else { &library }),
            "ARM interpreter policy",
        );
        let headers = readelf_stdout(&["-lW"], &image);
        if let Some(expected) = expected {
            assert!(headers.contains(&format!("interpreter: {expected}]")), "{headers}");
        } else {
            assert!(!headers.contains("interpreter:"), "{headers}");
        }
    }
}
