#![cfg(target_os = "linux")]
//! Round-3 audit of bald's `ld.lld` personality against the pinned LLD 23 on
//! ELF targets (x86-64, aarch64, riscv64): dynamic symbol tables, symbol
//! versions, IFUNC canonicalization, PLT ranking and link reports.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Which linker performs a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Linker {
    Reference,
    Bald,
}

const BOTH: [Linker; 2] = [Linker::Reference, Linker::Bald];

struct Work {
    dir: tempfile::TempDir,
    bald_lld: PathBuf,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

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
        let dir = tempfile::tempdir().expect("create temp dir");
        let bald_dir = dir.path().join("bald-bin");
        std::fs::create_dir(&bald_dir).expect("create bald dir");
        let bald_lld = bald_dir.join("ld.lld");
        std::os::unix::fs::symlink(bald_executable(), &bald_lld).expect("symlink bald as ld.lld");
        Some(Work { dir, bald_lld })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text).expect("write input");
        path
    }

    fn ld_path(&self, linker: Linker) -> PathBuf {
        match linker {
            Linker::Reference => reference_lld_path(Flavor::LdLld),
            Linker::Bald => self.bald_lld.clone(),
        }
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Run `ld.lld` (reference or bald) directly.
    fn ld(&self, linker: Linker, args: &[&str]) -> Output {
        self.run(&self.ld_path(linker), args)
    }

    fn ld_ok(&self, linker: Linker, args: &[&str]) {
        let out = self.ld(linker, args);
        assert!(out.status.success(), "{linker:?} ld.lld {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    }

    /// Link through clang with `-fuse-ld=lld --ld-path=<linker>`.
    fn clang_link(&self, linker: Linker, args: &[&str]) {
        let ld_path = format!("--ld-path={}", self.ld_path(linker).display());
        let mut all = vec!["-fuse-ld=lld", ld_path.as_str()];
        all.extend_from_slice(args);
        let out = self.run(Path::new("clang"), &all);
        assert!(
            out.status.success(),
            "{linker:?} clang link {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn assemble(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let triple = format!("-triple={triple}");
        let object = format!("{name}.o");
        self.ok("llvm-mc", &[triple.as_str(), "-filetype=obj", &format!("{name}.s"), "-o", object.as_str()]);
        object
    }

    fn readelf(&self, args: &[&str], file: &str) -> String {
        let mut all = vec!["-W"];
        all.extend_from_slice(args);
        all.push(file);
        let out = self.run(Path::new("llvm-readelf"), &all);
        assert!(out.status.success(), "llvm-readelf {all:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `.dynsym` rows as (type, bind, name) in table order.
    fn dynsyms(&self, file: &str) -> Vec<(String, String, String)> {
        self.readelf(&["--dyn-syms"], file)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() >= 8
                    && fields[0].strip_suffix(':').is_some_and(|n| n.parse::<u32>().is_ok_and(|n| n != 0)))
                .then(|| (fields[3].to_string(), fields[4].to_string(), fields[7].to_string()))
            })
            .collect()
    }

    fn dynsym_names(&self, file: &str) -> Vec<String> {
        self.dynsyms(file).into_iter().map(|(_, _, name)| name).collect()
    }
}

/// Severity: runtime.
///
/// LLD 23 (`redirectSymbols`) merges a non-default `foo@V1` definition into
/// the default `foo@@V1` of the same version: the stronger definition wins
/// the single `foo@@V1` entry (a strong `foo@V1` beats a weak `foo@@V1`; two
/// strong ones are a duplicate-symbol error), and `foo@V1` disappears from
/// the symbol table. bald's ld.lld personality now keeps the two
/// independent (an over-reach of cb9a905a4 "Keep LLD explicit and default
/// version definitions independent"): it exports both `foo@V1` and a weak
/// `foo@@V1` at the losing body. glibc binds a `foo@V1` reference to
/// whichever entry the hash chain reaches first, so the library's own
/// `foo()` call and a program's `foo()` run the weak body (2) instead of the
/// strong one LLD chose (1). Two strong definitions are silently accepted
/// with the same ambiguity.
#[test]
fn lld_merges_hidden_and_default_definitions_of_the_same_version() {
    let Some(w) = Work::new(&["clang"]) else {
        return;
    };
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipping: needs an x86-64 host to run the program");
        return;
    }
    w.write(
        "l1.c",
        "__attribute__((weak)) int foo_new(void) { return 2; }\n\
         __asm__(\".symver foo_new, foo@@V1\");\n\
         int use(void) { extern int foo(void); return foo(); }\n",
    );
    w.write("l2.c", "int foo_old(void) { return 1; }\n__asm__(\".symver foo_old, foo@V1\");\n");
    w.write("l.map", "V1 { global: foo; use; local: *; };\n");
    w.write("m.c", "#include <stdio.h>\nint foo(void); int use(void);\nint main(void) { printf(\"%d %d\\n\", foo(), use()); return 0; }\n");
    w.ok("clang", &["-O1", "-fPIC", "-c", "l1.c", "-o", "l1.o"]);
    w.ok("clang", &["-O1", "-fPIC", "-c", "l2.c", "-o", "l2.o"]);
    for linker in BOTH {
        let dir = format!("{linker:?}");
        std::fs::create_dir_all(w.path(&dir)).unwrap();
        let lib = format!("{dir}/libl.so");
        w.clang_link(linker, &["-shared", "l1.o", "l2.o", "-Wl,--version-script=l.map", "-o", &lib]);
        let exe = format!("{dir}/m");
        let lpath = format!("-L{dir}");
        w.clang_link(Linker::Reference, &["m.c", &lpath, "-ll", "-o", &exe]);
        let out = Command::new(w.path(&exe)).env("LD_LIBRARY_PATH", w.path(&dir)).output().expect("run program");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "1 1\n",
            "{linker:?}: library dynsym:\n{}",
            w.readelf(&["--dyn-syms"], &lib)
        );
    }
}

/// Severity: wrong-output.
///
/// LLD 23 writes `.gnu.version` index 0 (`VER_NDX_LOCAL`) for every
/// unversioned *undefined* `.dynsym` entry that no shared library defines
/// (strong `ext`, weak `wext`, crtstuff's `_ITM_*`/`__gmon_start__`), in
/// executables and shared libraries on every target; only imports bound to
/// an unversioned shared-library definition get 1 (`VER_NDX_GLOBAL`). bald
/// writes 1 for all of them, so every bald ld.lld output with a
/// `.gnu.version` differs from LLD's in those entries (readelf/llvm-readelf
/// show `*global*` instead of `*local*`).
#[test]
fn lld_unversioned_undefined_dynamic_symbols_get_version_index_zero() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-readelf"]) else {
        return;
    };
    let obj =
        w.assemble("x86_64-linux-gnu", "vu", ".globl api\napi:\n call ext@PLT\n call wext@PLT\n ret\n.weak wext\n");
    w.write("vu.map", "V1 { global: api; local: *; };\n");
    for linker in BOTH {
        let out = format!("vu-{linker:?}.so");
        w.ld_ok(linker, &["-shared", &obj, "--version-script=vu.map", "-o", &out]);
        let names = w.dynsym_names(&out);
        let versym = w.readelf(&["-V"], &out);
        let row = versym
            .lines()
            .find(|line| line.trim_start().starts_with("000:"))
            .unwrap_or_else(|| panic!("{linker:?}: no .gnu.version rows:\n{versym}"));
        let indices: Vec<&str> = row.split_whitespace().skip(1).step_by(2).collect();
        for undefined in ["ext", "wext"] {
            let at = names.iter().position(|name| name == undefined).expect("undefined symbol in .dynsym") + 1;
            assert_eq!(indices.get(at), Some(&"0"), "{linker:?}: versym of {undefined}:\n{versym}");
        }
    }
}

/// Severity: wrong-output.
///
/// In a dynamically linked non-PIE executable LLD 23 puts every undefined
/// symbol a regular object references into `.dynsym` (`includeInDynsym`),
/// even when the link settles the reference itself: a weak undefined `w1`
/// used only by an absolute `mov $w1, %eax` (crtbegin's `_ITM_*` hooks in
/// every gcc-crt executable, glibc's `__gmon_start__` users) or a strong
/// undefined left by `--unresolved-symbols=ignore-all` /
/// `--warn-unresolved-symbols`. bald omits those names from `.dynsym` on
/// x86-64, aarch64 and riscv64 non-PIE executables (PIE and shared outputs
/// agree), so the dynamic symbol table and `.gnu.hash`/`.gnu.version` differ
/// from LLD's.
#[test]
fn lld_non_pie_executable_lists_statically_settled_undefined_symbols() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-readelf"]) else {
        return;
    };
    let lib = w.assemble("x86_64-linux-gnu", "s", ".globl s\ns: ret\n");
    w.ld_ok(Linker::Reference, &["-shared", &lib, "-o", "libs.so"]);
    let obj = w.assemble(
        "x86_64-linux-gnu",
        "w1",
        ".globl _start\n.weak w1\n_start:\n mov $w1, %eax\n mov $s1, %eax\n call s@PLT\n ret\n",
    );
    for linker in BOTH {
        let out = format!("w1-{linker:?}");
        w.ld_ok(linker, &[&obj, "libs.so", "--unresolved-symbols=ignore-all", "-o", &out]);
        let names = w.dynsym_names(&out);
        for name in ["w1", "s1"] {
            assert!(names.iter().any(|n| n == name), "{linker:?}: {name} missing from .dynsym {names:?}");
        }
    }
}

/// Severity: runtime.
///
/// In a RISC-V position-independent output (`-pie`, `-shared`), when a
/// non-preemptible IFUNC gets a canonical address (a direct PC-relative
/// reference such as `lla`/`auipc` to a protected, hidden or executable-local
/// IFUNC), LLD 23 makes its `.iplt` entry the function's address everywhere:
/// an absolute data word naming it gets `R_RISCV_RELATIVE` to that entry,
/// just as on x86-64 and aarch64, where bald's ld.lld personality agrees.
/// On riscv64 bald writes `R_RISCV_IRELATIVE` (the implementation's
/// address) into the data word, while code and the exported symbol use the
/// `.iplt` entry, so `tab[0] == &pf` is false in the library, in a program
/// using it, and inside a PIE (LLD: true). Over-reach of the F2210 repair,
/// which applied GNU ld's RISC-V IRELATIVE rule to the ld.lld personality
/// too.
#[test]
fn lld_riscv64_pic_data_word_names_canonical_ifunc_plt_entry() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "l.c",
        "static int impl(void) { return 18; }\n\
        static void *res(void) { return (void *)impl; }\n\
        __attribute__((visibility(\"protected\"))) int pf(void) __attribute__((ifunc(\"res\")));\n",
    );
    // Keep address references in another translation unit: clang may fold
    // same-TU IFUNC addresses to the resolver's known implementation.
    w.write(
        "references.c",
        "extern int pf(void);\n\
        void *tab[] = { (void *)&pf };\n\
        void *code_addr(void) { void *p; __asm__(\"lla %0, pf\" : \"=r\"(p)); return p; }\n",
    );
    w.ok("clang", &["--target=riscv64-linux-gnu", "-O1", "-fPIC", "-c", "l.c", "-o", "l.o"]);
    w.ok("clang", &["--target=riscv64-linux-gnu", "-O1", "-fPIC", "-c", "references.c", "-o", "references.o"]);
    for linker in BOTH {
        let out = format!("l-{linker:?}.so");
        w.ld_ok(linker, &["-shared", "l.o", "references.o", "-o", &out]);
        let sections = w.readelf(&["-S"], &out);
        let section_addr = |name: &str| {
            sections
                .lines()
                .find(|line| line.split_whitespace().any(|field| field == name))
                .and_then(|line| {
                    let fields: Vec<&str> = line.split(']').nth(1)?.split_whitespace().collect();
                    u64::from_str_radix(fields.get(2)?, 16).ok()
                })
                .unwrap_or_else(|| panic!("{linker:?}: no {name}:\n{sections}"))
        };
        let (iplt, data) = (section_addr(".iplt"), section_addr(".data"));
        let relocs = w.readelf(&["-r"], &out);
        let word = relocs
            .lines()
            .find(|line| line.split_whitespace().next().and_then(|f| u64::from_str_radix(f, 16).ok()) == Some(data))
            .unwrap_or_else(|| panic!("{linker:?}: no relocation for tab[0]:\n{relocs}"));
        let fields: Vec<&str> = word.split_whitespace().collect();
        assert_eq!(fields.get(2), Some(&"R_RISCV_RELATIVE"), "{linker:?}: tab[0] relocation:\n{relocs}");
        assert_eq!(
            fields.last().and_then(|f| u64::from_str_radix(f, 16).ok()),
            Some(iplt),
            "{linker:?}: tab[0] must name the .iplt entry:\n{relocs}"
        );
    }
}

/// Severity: wrong-output.
///
/// LLD 23 (`handleNonPreemptibleIfunc`) gives a non-preemptible IFUNC a
/// canonical `.iplt` address only when some relocation references it
/// directly; GOT loads and PLT calls are not direct. So in a `-shared`
/// library whose *protected* IFUNC is reached only through the GOT
/// (`adrp`+`ldr :got:` on aarch64, `auipc %got_pcrel_hi` on riscv64, what
/// `-fPIC` emits for `(void *)&s0` in another translation unit), LLD keeps
/// `s0` an `STT_GNU_IFUNC` export at its resolver and fills the GOT slot with
/// `R_*_IRELATIVE`. bald's ld.lld personality on aarch64 and riscv64 makes
/// it canonical anyway: `.dynsym` exports `s0` as `FUNC` at a `.iplt` stub
/// and the GOT slot gets `R_*_RELATIVE` to it (x86-64 agrees with LLD), so
/// the library's dynamic symbol type and value differ from LLD's.
#[test]
fn lld_protected_ifunc_reached_only_through_got_stays_ifunc_export() {
    let Some(w) = Work::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    w.write(
        "l1.c",
        "static int impl(void) { return 38; }\n\
         static void *res(void) { return (void *)impl; }\n\
         __attribute__((visibility(\"protected\"))) int s0(void) __attribute__((ifunc(\"res\")));\n",
    );
    w.write("l2.c", "extern int s0(void);\nvoid *addr(void) { return (void *)&s0; }\n");
    w.write("empty.c", "int another(void) { return 0; }\n");
    for triple in ["aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let target = format!("--target={triple}");
        let (o1, o2) = (format!("l1-{triple}.o"), format!("l2-{triple}.o"));
        w.ok("clang", &[&target, "-O1", "-fPIC", "-c", "l1.c", "-o", &o1]);
        w.ok("clang", &[&target, "-O1", "-fPIC", "-c", "l2.c", "-o", &o2]);
        let empty = format!("empty-{triple}.o");
        let library = format!("libempty-{triple}.so");
        w.ok("clang", &[&target, "-O1", "-fPIC", "-c", "empty.c", "-o", &empty]);
        w.ld_ok(Linker::Reference, &["-shared", &empty, "-o", &library]);
        for shared in [true, false] {
            for linker in BOTH {
                let out = format!("p-{triple}-{shared}-{linker:?}.so");
                let mut args = if shared {
                    vec!["-shared"]
                } else {
                    vec!["--export-dynamic", "--dynamic-linker=/unused", "-e", "addr", &library]
                };
                args.extend([o1.as_str(), o2.as_str(), "-o", out.as_str()]);
                w.ld_ok(linker, &args);
                let s0 = w.dynsyms(&out).into_iter().find(|(_, _, name)| name == "s0").expect("s0 exported");
                assert_eq!(
                    s0.0,
                    "IFUNC",
                    "{triple} {shared} {linker:?}: s0 export:\n{}",
                    w.readelf(&["--dyn-syms", "-r"], &out)
                );
                assert!(w.readelf(&["-r"], &out).contains("IRELATIVE"), "GOT must use resolver result");
            }
        }
    }
}

/// Severity: runtime.
///
/// LLD 23 numbers PLT slots (and so `.rela.plt` JUMP_SLOTs) in symbol-table
/// insertion order. An archive member that LLD extracts while parsing the
/// archive (an earlier object already references it) inserts its
/// *undefined* references right then — before any later shared library on
/// the command line. bald's F2010 repair ranks archive armap symbols at the
/// archive's position but ranks such a member's undefined references (here
/// `ofn`, defined by the later `libd.so`) only at the shared library's
/// position. So with `x.o` (extracted, references `ofn`) ahead of `z.o`
/// (exported IFUNC `gif` whose resolver calls `ofn`) in `libz.a`, LLD
/// orders `ofn` before `gif`, and bald `gif` before `ofn`: under `-z now`
/// ld.so runs `gif`'s resolver before `ofn`'s slot is bound and the program
/// crashes (LLD: prints 11). Incomplete repair of F2010; the same ranks give
/// `.dynsym` imports a different order on x86-64, aarch64 and riscv64.
#[test]
fn lld_extracted_member_undefined_references_rank_before_later_shared_library() {
    let Some(w) = Work::new(&["clang", "llvm-ar"]) else {
        return;
    };
    if !cfg!(target_arch = "x86_64") {
        eprintln!("skipping: needs an x86-64 host to run the program");
        return;
    }
    w.write("d.c", "int ofn(void) { return 1; }\n");
    w.write("x.c", "int ofn(void);\nint xf(void) { return ofn(); }\n");
    w.write(
        "z.c",
        "int ofn(void);\n\
         static int i1(void) { return 1; }\nstatic int i2(void) { return 2; }\n\
         static void *res(void) { return ofn() == 1 ? (void *)i1 : (void *)i2; }\n\
         int gif(void) __attribute__((ifunc(\"res\")));\n\
         int zf(void) { return gif(); }\n",
    );
    w.write("l.c", "int xf(void); int zf(void);\nint api(void) { return xf() * 10 + zf(); }\n");
    w.write("m.c", "#include <stdio.h>\nint api(void);\nint main(void) { printf(\"%d\\n\", api()); return 0; }\n");
    for src in ["x", "z", "l"] {
        w.ok("clang", &["-O1", "-fPIC", "-c", &format!("{src}.c"), "-o", &format!("{src}.o")]);
    }
    w.ok("llvm-ar", &["rc", "libz.a", "x.o", "z.o"]);
    w.clang_link(Linker::Reference, &["-shared", "-fPIC", "d.c", "-o", "libd.so"]);
    for linker in BOTH {
        let dir = format!("{linker:?}");
        std::fs::create_dir_all(w.path(&dir)).unwrap();
        let lib = format!("{dir}/libl.so");
        w.clang_link(linker, &["-shared", "l.o", "libz.a", "-L.", "-ld", "-Wl,-z,now", "-o", &lib]);
        let exe = format!("{dir}/m");
        let lpath = format!("-L{dir}");
        w.clang_link(Linker::Reference, &["m.c", &lpath, "-ll", "-L.", "-ld", "-o", &exe]);
        let libs = format!("{}:{}", w.path(&dir).display(), w.dir.path().display());
        let out = Command::new(w.path(&exe)).env("LD_LIBRARY_PATH", libs).output().expect("run program");
        assert_eq!(
            (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code()),
            ("11\n".to_string(), Some(0)),
            "{linker:?}: .rela.plt:\n{}",
            w.readelf(&["-r"], &lib)
        );
    }
}

/// Severity: wrong-output.
///
/// `--why-extract` lists who caused each archive extraction. For a member
/// extracted to satisfy a `--defsym=zz=a4` expression LLD 23 writes the
/// reference as `<internal>`; bald writes the extracted member itself
/// (`libb.a(m4.o)  libb.a(m4.o)  a4`), claiming the member referenced its
/// own definition. (For `--undefined-glob` roots LLD writes
/// `--undefined-glob` where bald writes `<internal>`.)
#[test]
fn lld_why_extract_attributes_defsym_extraction_to_internal() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-ar"]) else {
        return;
    };
    let main = w.assemble("x86_64-linux-gnu", "main", ".globl _start\n_start: ret\n");
    let member = w.assemble("x86_64-linux-gnu", "m4", ".globl a4\na4: ret\n");
    w.ok("llvm-ar", &["rc", "libb.a", &member]);
    for linker in BOTH {
        let report = format!("why-{linker:?}.txt");
        let flag = format!("--why-extract={report}");
        let out = format!("defsym-{linker:?}");
        w.ld_ok(linker, &[&main, "libb.a", "--defsym=zz=a4", &flag, "-o", &out]);
        let text = std::fs::read_to_string(w.path(&report)).expect("read --why-extract report");
        assert_eq!(text, "reference\textracted\tsymbol\n<internal>\tlibb.a(m4.o)\ta4\n", "{linker:?}");
    }
}

/// Severity: wrong-output.
///
/// `--why-extract` names the command-line option that rooted an extraction.
/// For `--undefined-glob=PATTERN` LLD 23 writes `--undefined-glob` in the
/// reference column; bald writes `<internal>`, the label LLD reserves for
/// linker-internal references, so a tool reading the report cannot tell
/// glob-rooted members from `--defsym`/script ones.
#[test]
fn lld_why_extract_names_undefined_glob_roots() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-ar"]) else {
        return;
    };
    let main = w.assemble("x86_64-linux-gnu", "main", ".globl _start\n_start: ret\n");
    let member = w.assemble("x86_64-linux-gnu", "m4", ".globl a4\na4: ret\n");
    w.ok("llvm-ar", &["rc", "libb.a", &member]);
    for linker in BOTH {
        let report = format!("glob-{linker:?}.txt");
        let flag = format!("--why-extract={report}");
        let out = format!("glob-{linker:?}");
        w.ld_ok(linker, &[&main, "libb.a", "--undefined-glob=a?", &flag, "-o", &out]);
        let text = std::fs::read_to_string(w.path(&report)).expect("read --why-extract report");
        assert_eq!(text, "reference\textracted\tsymbol\n--undefined-glob\tlibb.a(m4.o)\ta4\n", "{linker:?}");
    }
}

/// Severity: wrong-output.
///
/// LLD 23 emits `DT_RELAENT` (`DT_RELENT` for REL targets) whenever the
/// output has a `.rela.dyn`, also when `--pack-dyn-relocs=android` (or
/// `android+relr`) packs it into `SHT_ANDROID_RELA` with
/// `DT_ANDROID_RELA`/`DT_ANDROID_RELASZ`. bald leaves `DT_RELAENT` out of
/// Android-packed outputs, so the dynamic section differs from LLD's.
#[test]
fn lld_android_packed_relocations_keep_relaent() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-readelf"]) else {
        return;
    };
    let obj = w.assemble("aarch64-linux-android", "an", ".data\n.globl d\nd:\n .quad d\n .quad ext\n .quad d+8\n");
    for pack in ["--pack-dyn-relocs=android", "--pack-dyn-relocs=android+relr"] {
        for linker in BOTH {
            let out = format!("an-{linker:?}.so");
            w.ld_ok(linker, &["-shared", &obj, pack, "-o", &out]);
            let dynamic = w.readelf(&["-d"], &out);
            assert!(dynamic.contains("(RELAENT)"), "{pack} {linker:?}:\n{dynamic}");
        }
    }
}

/// Severity: wrong-output.
///
/// When a non-PIE executable copy-relocates a shared-library object, LLD 23
/// also defines that object's aliases (other names at the same address,
/// e.g. glibc's `_environ`/`__environ` for `environ`) and lists them in
/// `.dynsym` in the library's own dynamic-symbol order, the order in which
/// the library inserted them into LLD's symbol table. bald lists the
/// aliases in a different order (`v mm za ab` instead of `v za ab mm`; on
/// glibc `__environ` before `_environ`), so `.dynsym` (and the hash tables
/// built from it) differs from LLD's on x86-64, aarch64 and riscv64.
#[test]
fn lld_copy_relocation_aliases_keep_shared_library_order() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-readelf"]) else {
        return;
    };
    let lib = w.assemble(
        "x86_64-linux-gnu",
        "al",
        ".data\n.globl v, za, ab, mm\n.weak za\n\
         .type v,@object\n.type za,@object\n.type ab,@object\n.type mm,@object\n\
         .size v,8\n.size za,8\n.size ab,8\n.size mm,8\nv:\nza:\nab:\nmm:\n .quad 5\n",
    );
    w.ld_ok(Linker::Reference, &["-shared", &lib, "--hash-style=sysv", "-o", "libal.so"]);
    let main = w.assemble("x86_64-linux-gnu", "alm", ".globl _start\n_start:\n mov v, %eax\n ret\n");
    for linker in BOTH {
        let out = format!("al-{linker:?}");
        w.ld_ok(linker, &[&main, "libal.so", "-o", &out]);
        assert_eq!(w.dynsym_names(&out), ["v", "za", "ab", "mm"], "{linker:?}");
    }
}

#[test]
fn lld_why_extract_keeps_expression_provenance_with_trailing_and_real_references() {
    let Some(w) = Work::new(&["llvm-mc", "llvm-ar"]) else {
        return;
    };
    let main = w.assemble("x86_64-linux-gnu", "provenance_main", ".globl _start\n_start: ret\n");
    let member = w.assemble("x86_64-linux-gnu", "provenance_member", ".globl a4\na4: ret\n");
    let trailing = w.assemble("x86_64-linux-gnu", "provenance_tail", ".data\n.quad 0\n");
    let regular = w.assemble("x86_64-linux-gnu", "provenance_ref", ".data\n.quad a4\n");
    w.ok("llvm-ar", &["rc", "provenance.a", &member]);
    for linker in BOTH {
        for ordinary_reference in [false, true] {
            for trailing_file in [false, true] {
                let report = format!("provenance-{linker:?}-{ordinary_reference}-{trailing_file}.txt");
                let flag = format!("--why-extract={report}");
                let image = format!("provenance-{linker:?}-{ordinary_reference}-{trailing_file}");
                let mut args = vec![main.as_str()];
                if ordinary_reference {
                    args.push(&regular);
                }
                args.push("provenance.a");
                if trailing_file {
                    args.push(&trailing);
                }
                args.extend(["--defsym=zz=a4", &flag, "-o", &image]);
                w.ld_ok(linker, &args);
                let text = std::fs::read_to_string(w.path(&report)).unwrap();
                let reference = if ordinary_reference { regular.as_str() } else { "<internal>" };
                assert_eq!(
                    text,
                    format!("reference\textracted\tsymbol\n{reference}\tprovenance.a({member})\ta4\n"),
                    "{linker:?}, ordinary_reference={ordinary_reference}, trailing_file={trailing_file}"
                );
            }
        }
    }
}
