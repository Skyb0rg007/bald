#![cfg(target_os = "linux")]
//! Round-5 audit of bald's `ld.lld` personality against the pinned LLD 23:
//! `.dynsym` membership rules, `-N`/`-n` layouts and LTO side outputs, with
//! compiler-generated inputs.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    dir: tempfile::TempDir,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

#[derive(Clone, Copy, Debug)]
enum Linker {
    Reference,
    Bald,
}

const BOTH: [Linker; 2] = [Linker::Reference, Linker::Bald];

impl Work {
    /// A scratch directory, or `None` (after explaining) when a tool is missing.
    fn new(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !have(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        Some(Work { dir: tempfile::tempdir().expect("create temp dir") })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write input");
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    /// Links with `ld.lld` (LLD 23 or bald under that name); must succeed.
    fn ld_ok(&self, linker: Linker, args: &[&str]) {
        let program = match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => {
                let dir = self.path("bald-bin");
                let lld = dir.join("ld.lld");
                if !lld.exists() {
                    std::fs::create_dir_all(&dir).expect("create bald dir");
                    std::os::unix::fs::symlink(bald_executable(), &lld).expect("symlink bald as ld.lld");
                }
                lld
            }
        };
        let out = self.run(&program, args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Names in `.dynsym`, without version suffixes.
    fn dynsym_names(&self, file: &str) -> Vec<String> {
        let out = self.ok("llvm-readelf", &["--dyn-syms", "-W", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.trim_start().split(':').next().is_some_and(|n| n.parse::<u32>().is_ok()))
            .filter_map(|line| line.split_whitespace().last())
            .filter(|name| !name.ends_with(':'))
            .map(|name| name.split('@').next().unwrap_or(name).to_owned())
            .collect()
    }

    /// `(p_vaddr, p_filesz)` of every PT_LOAD.
    fn loads(&self, file: &str) -> Vec<(u64, u64)> {
        let out = self.ok("llvm-readelf", &["-lW", file]);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| line.trim_start().starts_with("LOAD "))
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let hex = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("hex field");
                (hex(fields[2]), hex(fields[4]))
            })
            .collect()
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// LLD computes a symbol's output binding first: a global whose visibility
/// is not `STV_DEFAULT` becomes `STB_LOCAL` (`computeBinding`), and a local
/// is never exported, so an *undefined weak* reference declared hidden or
/// protected (`extern int hook(void) __attribute__((weak,
/// visibility("hidden")))`, the usual way to probe for an optional
/// in-module hook or a linker-defined symbol) never enters `.dynsym`. bald's
/// ld.lld personality lists every such reference as a `WEAK HIDDEN UND` /
/// `WEAK PROTECTED UND` dynamic symbol, in `-shared` libraries and in
/// executables linked against a DSO, on x86-64, aarch64, riscv64, armhf,
/// ppc64le and s390x alike. The library's dynamic symbol table, `.gnu.hash`
/// and `.gnu.version` gain imports that can never be bound (ABI checkers and
/// `nm -D` report them as undefined dependencies of the library).
#[test]
fn lld_non_default_visibility_undefined_weak_is_not_exported() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "h.c",
        "extern int hw(void) __attribute__((weak, visibility(\"hidden\")));\n\
         extern int hd __attribute__((weak, visibility(\"hidden\")));\n\
         extern int pw(void) __attribute__((weak, visibility(\"protected\")));\n\
         int *p = &hd;\n\
         int api(void) { return (hw ? hw() : 1) + (pw ? 2 : 0) + (p ? 1 : 0); }\n",
    );
    for target in ["x86_64-linux-gnu", "aarch64-linux-gnu"] {
        let obj = format!("h-{target}.o");
        w.ok("clang", &[&format!("--target={target}"), "-O1", "-fPIC", "-c", "h.c", "-o", &obj]);
        for linker in BOTH {
            let out = format!("libh-{target}-{linker:?}.so");
            w.ld_ok(linker, &["-shared", &obj, "-o", &out]);
            let names = w.dynsym_names(&out);
            for name in ["hw", "hd", "pw"] {
                assert!(
                    !names.iter().any(|n| n == name),
                    "{target} {linker:?}: non-default-visibility weak undefined {name} exported: {names:?}"
                );
            }
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// In an executable LLD makes an undefined symbol preemptible, and so a
/// `.dynsym` entry, only when the link has a shared-object input (or is
/// `-shared`): with no DSO nothing at run time can define it. A PIE linked
/// without DSOs (`clang -static-pie`, i.e. `-pie --no-dynamic-linker`, or a
/// freestanding `-pie`) therefore exports no weak undefined symbols; it
/// still has a `.dynsym` for its relative relocations. bald's ld.lld
/// personality exports every weak undefined it saw: a plain `clang
/// -static-pie hello.c` against glibc's libc.a gets 53 extra `WEAK UND`
/// entries (`__gmon_start__`, `_ITM_*`, `__pthread_key_create`,
/// `_nl_current_LC_*_used`, ...), visible to `nm -D`/`readelf --dyn-syms`
/// and changing `.gnu.hash`/`.dynstr`. Non-PIE links and links with a DSO
/// agree with LLD.
#[test]
fn lld_pie_without_shared_inputs_exports_no_weak_undefined() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "w.c",
        "extern int w1(void) __attribute__((weak));\n\
         extern int w2 __attribute__((weak));\n\
         int *p2 = &w2;\n\
         void _start(void) { if (w1) w1(); __builtin_trap(); }\n",
    );
    w.ok("clang", &["--target=x86_64-linux-gnu", "-O1", "-fPIE", "-c", "w.c", "-o", "w.o"]);
    for mode in [&["-pie", "--no-dynamic-linker"][..], &["-pie"][..]] {
        for linker in BOTH {
            let out = format!("w-{linker:?}-{}", mode.len());
            let mut args = mode.to_vec();
            args.extend(["w.o", "-o", &out]);
            w.ld_ok(linker, &args);
            let names = w.dynsym_names(&out);
            for name in ["w1", "w2"] {
                assert!(!names.iter().any(|n| n == name), "{linker:?} {mode:?}: {name} exported: {names:?}");
            }
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Under `-N`/`--omagic` (and `-n`) LLD maps no headers: the single LOAD of
/// a static image starts at its first section, so with `-Ttext=0x100000
/// --image-base=0` (the command line LLD's "specify --image-base" error
/// leads xv6-style `-N -e start -Ttext <addr>` boot/kernel links to) the
/// LOAD is `0x100000`, a few bytes long. bald's ld.lld personality, which
/// documents the same rule, starts the LOAD at the image base instead
/// whenever the text is placed above it: one LOAD from 0 to 0x100040 with a
/// 1 MiB zero-filled file. A multiboot loader or ELF boot loader that copies
/// PT_LOADs writes a megabyte of zeros over low memory (IVT, BIOS data,
/// the loader itself); with `-Ttext=0x500000` and the default base the
/// image gains 1 MiB of padding mapped at 0x400000.
#[test]
fn lld_omagic_load_starts_at_text_above_image_base() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "boot.c",
        "static const char msg[] = \"hello\";\n\
         void _start(void) { for (const char *s = msg; *s; s++) __asm__ volatile(\"outb %%al,$0xe9\" :: \"a\"(*s)); for (;;); }\n",
    );
    w.ok("clang", &["--target=i386-unknown-linux-gnu", "-ffreestanding", "-fno-pic", "-Os", "-c", "boot.c"]);
    for magic in ["-N", "-n"] {
        for linker in BOTH {
            let out = format!("boot-{magic}-{linker:?}");
            w.ld_ok(
                linker,
                &["-m", "elf_i386", magic, "-e", "_start", "-Ttext=0x100000", "--image-base=0", "boot.o", "-o", &out],
            );
            let loads = w.loads(&out);
            let first = loads.first().copied().unwrap_or_default();
            assert!(
                first.0 == 0x100000 && first.1 < 0x1000,
                "{linker:?} {magic}: first LOAD (vaddr, filesz) = {first:#x?}, all {loads:#x?}"
            );
        }
    }
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// LLD 23's `--save-temps` names each native object it compiles after the
/// output and the module: ThinLTO backends write `<out>.lto.<module stem>.o`
/// (`x.lto.a.o`, `x.lto.b.o` for `a.o b.o`), and full LTO split with
/// `--lto-partitions=2` writes `x.lto.o` and `x.lto.1.o`; the same naming
/// `--lto-emit-asm` uses (`x.lto.a.s`), which bald already follows. bald's
/// ld.lld personality writes LLVMgold's names `x.lto.o1`, `x.lto.o2`, so
/// scripts and developers looking for the per-module codegen of a ThinLTO
/// or partitioned link find nothing.
#[test]
fn lld_save_temps_names_native_lto_objects_like_lld() {
    let Some(w) = Work::new(&["clang"]) else {
        return;
    };
    w.write("a.c", "int b(int);\nint main(int c, char **v) { return b(c) - 6; }\n");
    w.write("b.c", "int b(int x) { return x + 5; }\n");
    w.ok("clang", &["-flto=thin", "-O2", "-c", "a.c", "b.c"]);
    w.ok("clang", &["-flto", "-O2", "-c", "a.c", "-o", "fa.o"]);
    w.ok("clang", &["-flto", "-O2", "-c", "b.c", "-o", "fb.o"]);
    for linker in BOTH {
        let thin = format!("t{linker:?}");
        w.ld_ok(linker, &["-e", "main", "--save-temps", "a.o", "b.o", "-o", &thin]);
        let full = format!("f{linker:?}");
        w.ld_ok(linker, &["-e", "main", "--save-temps", "--lto-partitions=2", "fa.o", "fb.o", "-o", &full]);
        for expected in [format!("{thin}.lto.a.o"), format!("{thin}.lto.b.o"), format!("{full}.lto.1.o")] {
            assert!(w.path(&expected).is_file(), "{linker:?}: --save-temps did not write {expected}");
        }
    }
}
