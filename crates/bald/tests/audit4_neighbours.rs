#![cfg(target_os = "linux")]
//! Round-4 neighbourhood sweep: rules that earlier audit tests record as
//! broken (or that recent commits repaired) in one place, checked against
//! other architecture backends, personalities and output kinds.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::cross::{Cross, Ld};
use bald_test_support_base::elf_tools::available;

struct Dir {
    dir: tempfile::TempDir,
}

impl Dir {
    /// A scratch directory, or `None` when a required tool is missing.
    fn new(tools: &[&str]) -> Option<Self> {
        for tool in tools {
            if !available(tool) {
                eprintln!("skipping: {tool} is not available");
                return None;
            }
        }
        Some(Self { dir: tempfile::tempdir().unwrap() })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Assemble `source` for `triple` with clang's integrated assembler.
    fn asm(&self, triple: &str, name: &str, source: &str) -> PathBuf {
        let src = self.path(&format!("{name}.s"));
        std::fs::write(&src, source).unwrap();
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg(format!("--target={triple}"))
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// Compile C `source` for `triple` with clang (`-O1 -fPIC`).
    fn cc(&self, triple: &str, name: &str, source: &str) -> PathBuf {
        let src = self.path(&format!("{name}.c"));
        std::fs::write(&src, source).unwrap();
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg(format!("--target={triple}"))
            .args(["-O1", "-fPIC", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang {name}: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald in its default GNU ld personality.
    fn gnu(&self, args: &[&str]) -> Output {
        Command::new(bald_executable()).env("BALD_CACHE", "0").current_dir(self.dir.path()).args(args).output().unwrap()
    }

    fn readelf(&self, args: &[&str], file: &str) -> String {
        let out = Command::new("llvm-readelf").current_dir(self.dir.path()).args(args).arg(self.path(file)).output();
        let out = out.unwrap();
        assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Links an executable whose only reference to a shared library's variable
/// `obj` is a PC-relative word in `.data`, and checks that GNU ld's copy
/// relocation elimination applies: a dynamic `reloc` against `obj` and no
/// copy relocation.
fn writable_pc_relative_word_stays_dynamic(triple: &str, emulation: &str, words: &[(&str, &str)]) {
    let Some(t) = Dir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let lib = t.asm(triple, "lib", ".data\n.globl obj\n.type obj,@object\n.size obj,8\nobj: .quad 7\n");
    ok(&t.gnu(&["-m", emulation, "-shared", s(&lib), "-o", "libobj.so"]), "library");
    let mut failures = Vec::new();
    for (index, (word, reloc)) in words.iter().enumerate() {
        let main = t.asm(
            triple,
            &format!("main{index}"),
            &format!(".text\n.globl _start\n_start: nop\n.data\nword: {word}\n.long 0x11223344\n"),
        );
        for (mode, high) in [("-no-pie", false), ("-pie", false), ("-no-pie", true)] {
            if mode == "-pie" && triple.starts_with("s390x") {
                // GNU ld refuses the PIE form on s390x; only the executable is compared.
                continue;
            }
            let mut args = vec!["-m", emulation, mode, "-dynamic-linker", "/lib/ld.so.1"];
            if high {
                args.push("-Tdata=0x90000000");
            }
            args.extend([s(&main), "libobj.so", "-o", "exe"]);
            let out = t.gnu(&args);
            ok(&out, &format!("{word} {mode}"));
            let data = t.readelf(&["-x", ".data"], "exe");
            let sentinel = if triple.starts_with("s390x") { "11223344" } else { "44332211" };
            assert!(data.contains(sentinel), "loader-field clearing overwrote adjacent data: {data}");
            let relocs = t.readelf(&["-rW"], "exe");
            let copy = relocs.lines().any(|line| line.contains("_COPY"));
            let dynamic = relocs.lines().any(|line| line.contains(reloc) && line.contains("obj"));
            if copy || !dynamic {
                failures
                    .push(format!("`{word}` {mode}: expected a dynamic {reloc} obj and no copy relocation:\n{relocs}"));
            }
        }
    }
    assert!(failures.is_empty(), "{triple}: GNU ld keeps writable PC-relative words dynamic:\n{}", failures.join("\n"));
}

/// Severity: wrong-output. Input: realistic-asm.
/// GNU ld's 64-bit PowerPC backend eliminates a copy relocation when every
/// non-GOT reference to a shared library's variable sits in a writable
/// section (`ppc64_elf_adjust_dynamic_symbol`, ELIMINATE_COPY_RELOCS): a
/// PC-relative word in `.data` (`.long obj - .`, `.quad obj - .`) becomes a
/// dynamic `R_PPC64_REL32`/`R_PPC64_REL64 obj` and `obj` stays undefined in
/// `.dynsym` (powerpc64le-linux-gnu-ld, `-no-pie` and `-pie`). bald's GNU
/// personality keeps absolute words dynamic (`.quad obj` →
/// `R_PPC64_ADDR64`), but sends the PC-relative forms the direct-reference
/// way: an `R_PPC64_COPY obj`, a `.bss` copy sized from link-time metadata
/// and `obj` defined in the executable (in a PIE too), so the library's own
/// data is shadowed. The ppc64 counterpart of the x86-64 finding
/// `x86_64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic`, in a
/// separate backend: `crates/bald-reloc-scan-ppc64/src/lib.rs` (`address_form`
/// lists `R_PPC64_REL32`/`REL64`, whose DSO data targets become
/// `ImportKind::AbsRef` + `Direct`). Reference: GNU ld 2.42 (no 2.44 ppc64
/// cross ld is installed; the rule predates both).
#[test]
fn ppc64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic() {
    writable_pc_relative_word_stays_dynamic(
        "powerpc64le-linux-gnu",
        "elf64lppc",
        &[(".long obj - .", "R_PPC64_REL32"), (".quad obj - .", "R_PPC64_REL64")],
    );
}

/// Severity: wrong-output. Input: realistic-asm.
/// GNU ld's s390 backend eliminates the copy relocation the same way
/// (`elf_s390_adjust_dynamic_symbol`: no dynamic relocations in read-only
/// sections means none is needed): in a non-PIE executable a `.long obj - .`
/// or `.quad obj - .` in `.data` against a shared library's variable becomes
/// a dynamic `R_390_PC32`/`R_390_PC64 obj` with `obj` undefined in
/// `.dynsym` (s390x-linux-gnu-ld). bald's GNU personality writes an
/// `R_390_COPY obj` instead and defines `obj` in the executable's `.bss`.
/// Separate backend from the x86-64 and ppc64 cases:
/// `crates/bald-reloc-scan-s390x/src/lib.rs` (the `R_390_PC32`/`PC64` arm
/// for imports). Reference: GNU ld 2.42 (no 2.44 s390x cross ld is
/// installed; the rule predates both).
#[test]
fn s390x_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic() {
    writable_pc_relative_word_stays_dynamic(
        "s390x-linux-gnu",
        "elf64_s390",
        &[(".long obj - .", "R_390_PC32"), (".quad obj - .", "R_390_PC64")],
    );
}

const PROTECTED_IFUNC_LIB: &str = "static int impl(void) { return 3; }\n\
     static void *res(void) { return (void *)impl; }\n\
     __attribute__((visibility(\"protected\"))) int prot(void) __attribute__((ifunc(\"res\")));\n\
     ";

/// Severity: runtime. Input: compiler-generated.
/// GNU ld treats a shared library's *protected* IFUNC as address-preemptible
/// on every target with IFUNC support, not only AArch64 and RISC-V: it
/// stays an `STT_GNU_IFUNC` export at its resolver and every address word
/// naming it is symbolic (s390x `R_390_64 prot`, ARM `R_ARM_ABS32 prot`,
/// ppc64le `R_PPC64_ADDR64 prot`), so the loader binds the library's
/// `&prot` to the same canonical address a non-PIC executable uses. bald's
/// GNU personality applies that policy only to `EM_AARCH64`/`EM_RISCV`
/// (`crates/bald-layout-dyn-common/src/binding.rs`, `protected_address`): on
/// s390x, ARM and ppc64le it exports `prot` as a plain `FUNC` at its `.iplt`
/// stub and writes `tab[0]` as an `R_*_RELATIVE` to that stub. A non-PIE
/// s390x program linked by GNU ld against such a library (its `larl prot`
/// takes a canonical PLT address) then sees `tab[0] != &prot` (prints `0 3`;
/// with GNU's library `1 3`). Neighbour of F2224/F1873, whose policy was
/// keyed to AArch64 and RISC-V. Reference: GNU ld 2.42 cross linkers (no
/// 2.44 builds for these targets are installed).
#[test]
fn gnu_shared_protected_ifunc_address_stays_preemptible_on_other_targets() {
    let Some(t) = Dir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let mut failures = Vec::new();
    for (triple, word) in [
        ("s390x-linux-gnu", "R_390_64"),
        ("arm-linux-gnueabihf", "R_ARM_ABS32"),
        ("powerpc64le-linux-gnu", "R_PPC64_ADDR64"),
    ] {
        let object = t.cc(triple, &format!("prot-{triple}"), PROTECTED_IFUNC_LIB);
        // Keep the pointer initializer outside the resolver's translation unit;
        // clang can fold a same-TU IFUNC address to its known implementation.
        let pointers =
            t.cc(triple, &format!("pointers-{triple}"), "extern int prot(void); void *tab[] = { (void *)prot };\n");
        let lib = format!("libprot-{triple}.so");
        ok(&t.gnu(&["-shared", s(&object), s(&pointers), "-o", &lib]), triple);
        let dynsym = t.readelf(&["--dyn-syms", "-W"], &lib);
        let relocs = t.readelf(&["-rW"], &lib);
        let export = dynsym.lines().find(|line| line.split_whitespace().last() == Some("prot"));
        if !export.is_some_and(|line| line.contains("IFUNC")) {
            failures.push(format!("{triple}: `prot` must stay an IFUNC export: {export:?}"));
        }
        if !triple.starts_with("s390x") {
            assert!(
                !relocs.contains("IRELATIVE"),
                "{triple}: an unused local resolver slot would run an extra resolver: {relocs}"
            );
        }
        if !relocs.lines().any(|line| line.contains(word) && line.contains("prot")) {
            failures.push(format!("{triple}: `tab[0]` must be a symbolic {word} prot:\n{relocs}"));
        }
    }
    if let Some(cross) = Cross::glibc(
        "s390x-linux-gnu-",
        &["qemu-s390x-static", "qemu-s390x"],
        "/usr/s390x-linux-gnu",
        false,
        "skipping the s390x run: no toolchain, sysroot or qemu-s390x",
    ) {
        std::fs::create_dir_all(cross.path("lib")).unwrap();
        cross.write("l.c", &format!("{PROTECTED_IFUNC_LIB}\nvoid *tab[] = {{ (void *)prot }};\n"));
        cross.write(
            "m.c",
            "#include <stdio.h>\nint prot(void); extern void *tab[];\n\
             int main(void) { printf(\"%d %d\\n\", tab[0] == (void *)prot, prot()); return 0; }\n",
        );
        cross.cc(&["-O1", "-fPIC", "-shared", "-Wl,-soname,libl.so", "l.c", "-o", "lib/libl.so"]);
        cross.ok("gcc", Ld::Gnu, &["-O1", "-no-pie", "m.c", "-Llib", "-ll", "-o", "m"]);
        let (out, code) = cross.run_in("m", "lib", &[]);
        if code != Some(0) || !out.starts_with("1 3\n") {
            failures.push(format!("s390x: GNU-linked program with bald's library printed {out:?} ({code:?})"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
