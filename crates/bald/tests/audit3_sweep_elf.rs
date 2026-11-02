#![cfg(target_os = "linux")]
//! Round-3 incomplete-repair sweep over recent ELF relocation, dynamic-linking,
//! IFUNC, symbol-version and TLS repairs: each test checks a rule a recent
//! commit repaired in one place against a neighbouring personality,
//! architecture, output kind or relocation form.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_base::fs::make_file_link;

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

    /// bald in its default GNU ld personality.
    fn gnu(&self, args: &[&str]) -> Output {
        Command::new(bald_executable()).env("BALD_CACHE", "0").current_dir(self.dir.path()).args(args).output().unwrap()
    }

    /// bald invoked as `ld.lld`.
    fn lld(&self, args: &[&str]) -> Output {
        let driver = self.path("ld.lld");
        if !driver.exists() {
            make_file_link(bald_executable(), &driver).unwrap();
        }
        Command::new(driver).env("BALD_CACHE", "0").current_dir(self.dir.path()).args(args).output().unwrap()
    }

    fn tool(&self, tool: &str, args: &[&str], file: &str) -> String {
        let out = Command::new(tool).current_dir(self.dir.path()).args(args).arg(self.path(file)).output().unwrap();
        assert!(out.status.success(), "{tool}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The first little-endian 64-bit word of `section`.
    fn first_word(&self, file: &str, section: &str) -> u64 {
        let dump = self.tool("llvm-objdump", &["-s", "-j", section], file);
        let line = dump.lines().find(|line| line.starts_with(' ')).expect("section contents");
        let hex: String = line.split_whitespace().skip(1).take(2).collect();
        let bytes: Vec<u8> = (0..8).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        u64::from_le_bytes(bytes.try_into().unwrap())
    }
}

fn ok(out: &Output, what: &str) {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Severity: wrong-output.
/// GNU ld's x86 backends avoid a copy relocation when every non-GOT
/// reference to a shared library's variable sits in a writable section: the
/// references then become dynamic relocations of their own
/// (ELIMINATE_COPY_RELOCS). For a PC-relative word in `.data`
/// (`.long obj - .`, `.quad obj - .`) GNU ld 2.44 writes a dynamic
/// `R_X86_64_PC32`/`R_X86_64_PC64 obj` and leaves `obj` undefined in
/// `.dynsym`, in executables and PIEs alike. bald's GNU personality does this
/// for absolute words (`.quad obj` → `R_X86_64_64`) and for i386's
/// `R_386_PC32`, but an x86-64 PC-relative word against an import goes the
/// direct-reference way: a `R_X86_64_COPY obj`, a `.bss` copy and `obj`
/// defined in the executable, so the library's own data is shadowed by a copy
/// sized from link-time metadata. Incomplete repair of F2031/F2032 (writable
/// PC-relative words become dynamic PC records only for undefined weak and
/// shared-library targets). Likely `crates/bald-reloc-scan-x86-64/src/lib.rs`
/// (`RK_DIRECT` arm for imports in writable holders).
#[test]
fn x86_64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic() {
    let Some(t) = Dir::new(&["clang", "llvm-readelf"]) else {
        return;
    };
    let lib = t.asm("x86_64-linux-gnu", "lib", ".data\n.globl obj\n.type obj,@object\n.size obj,8\nobj: .quad 7\n");
    ok(&t.gnu(&["-m", "elf_x86_64", "-shared", s(&lib), "-o", "libobj.so"]), "library");
    let main = t.asm("x86_64-linux-gnu", "main", ".text\n.globl _start\n_start: ret\n.data\nword: .long obj - .\n");
    for mode in ["-no-pie", "-pie"] {
        let out = t.gnu(&[
            "-m",
            "elf_x86_64",
            mode,
            "-dynamic-linker",
            "/lib64/ld-linux-x86-64.so.2",
            s(&main),
            "libobj.so",
            "-o",
            "exe",
        ]);
        ok(&out, mode);
        let relocs = t.tool("llvm-readelf", &["-rW"], "exe");
        assert!(!relocs.contains("R_X86_64_COPY"), "{mode}: GNU ld 2.44 writes no copy relocation:\n{relocs}");
        assert!(
            relocs.lines().any(|line| line.contains("R_X86_64_PC32") && line.contains("obj")),
            "{mode}: GNU ld 2.44 writes a dynamic R_X86_64_PC32 obj:\n{relocs}"
        );
    }
}

/// Severity: rejection.
/// GNU ld's RISC-V backend routes an `R_RISCV_JAL` to a loader-bound undefined
/// weak function through the function's PLT entry when another reference
/// (`call w` = `R_RISCV_CALL_PLT`) already gives it one, in a PIE as in a
/// shared library: GNU ld 2.44 links `call w; jal w` with `-pie` and both
/// instructions reach `.plt` (`R_RISCV_JUMP_SLOT w`). It refuses the `jal` only
/// when nothing creates a PLT entry. bald's GNU personality links the same
/// object with `-shared`, but refuses it in a PIE ("R_RISCV_JAL against `w`
/// cannot bind directly to a loader-bound weak symbol in a position-independent
/// output"). Incomplete repair of 98570f024 (which routed LoongArch's
/// loader-bound weak branches through their PLT entries). Likely
/// `crates/bald-reloc-scan-riscv64/src/lib.rs` (`check_direct_binding`).
#[test]
fn riscv64_gnu_pie_jal_to_loader_bound_weak_uses_its_plt_entry() {
    let Some(t) = Dir::new(&["clang", "llvm-readelf", "llvm-objdump"]) else {
        return;
    };
    let main = t.asm("riscv64-linux-gnu", "main", ".text\n.globl _start\n_start: call w\n jal w\n.weak w\n");
    let out = t.gnu(&[
        "-m",
        "elf64lriscv",
        "-pie",
        "-dynamic-linker",
        "/lib/ld-linux-riscv64-lp64d.so.1",
        s(&main),
        "-o",
        "exe",
    ]);
    ok(&out, "GNU ld 2.44 links the jal through the PLT entry the call creates");
    let sections = t.tool("llvm-readelf", &["-SW"], "exe");
    let plt = sections
        .lines()
        .filter_map(|line| line.split_once(']'))
        .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&".plt"))
        .expect("PLT section");
    let begin = u64::from_str_radix(plt[2], 16).unwrap();
    let end = begin + u64::from_str_radix(plt[4], 16).unwrap();
    let dump = t.tool("llvm-objdump", &["-d", "--no-show-raw-insn", "--section=.text"], "exe");
    let jumps: Vec<u64> = dump
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_once(':')?.1.split_whitespace().collect();
            if fields.first() != Some(&"jal") {
                return None;
            }
            fields.iter().find_map(|operand| {
                operand.strip_prefix("0x").and_then(|value| u64::from_str_radix(value.trim_end_matches(','), 16).ok())
            })
        })
        .collect();
    assert!(
        !jumps.is_empty() && jumps.iter().all(|target| (begin..end).contains(target)),
        "both calls must reach the PLT, rather than address zero: {dump}"
    );
}

/// Severity: rejection.
/// LLD 23 refuses GOT-generating and TLS-model relocations in a
/// non-allocated section (no GOT entry or code sequence exists there; it
/// reports "unknown relocation"), in every output kind. bald's ld.lld
/// personality refuses AArch64's initial-exec GOT forms there since
/// 3a0e6e54d, but still links `.debug_info` words carrying
/// `R_AARCH64_TLSDESC_ADR_PAGE21`, `R_AARCH64_TLSGD_ADR_PAGE21` or
/// `R_AARCH64_ADR_GOT_PAGE` into static executables and PIEs, writing
/// relaxed or page-address bits into the debug data. Incomplete repair of
/// 3a0e6e54d. Likely `crates/bald-output-apply-aarch64-site/src/lib.rs`
/// (the check covers only `TLSIE_*`).
#[test]
fn aarch64_lld_got_and_tls_relocations_in_debug_sections_are_refused() {
    let Some(t) = Dir::new(&["clang"]) else {
        return;
    };
    for rtype in [
        "R_AARCH64_TLSDESC_ADR_PAGE21",
        "R_AARCH64_TLSGD_ADR_PAGE21",
        "R_AARCH64_ADR_GOT_PAGE",
        "R_AARCH64_TLSLD_ADR_PAGE21",
        "R_AARCH64_TLSLE_ADD_TPREL_HI12",
        "R_AARCH64_TLSLD_MOVW_DTPREL_G2",
    ] {
        let object = t.asm(
            "aarch64-linux-gnu",
            "debug",
            &format!(
                ".text\n.globl _start\n_start: ret\n.section .tdata,\"awT\",@progbits\n.globl tv\ntv: .long 1\n\
                 .section .debug_info,\"\",@progbits\n.long 0\n.reloc 0, {rtype}, tv\n"
            ),
        );
        for mode in ["-static", "-pie"] {
            let out = t.lld(&[mode, s(&object), "-o", "image"]);
            assert!(!out.status.success(), "{rtype} {mode}: LLD 23 refuses it (unknown relocation)");
        }
    }
}

/// Severity: rejection.
/// GNU ld reports a symbol that only a shared library reached through
/// another library's DT_NEEDED defines ("undefined reference to symbol `f'
/// … DSO missing from command line") as a hard error whatever the
/// unresolved-symbol policy: GNU ld 2.44 refuses the link under
/// `--warn-unresolved-symbols` and `-z undefs` too. bald's GNU personality
/// reports it by default (b68ae9ac1), but under those options it downgrades
/// the reference to an undefined weak, links, and resolves `call f@PLT` to
/// address 0 with no dynamic symbol, so the PIE jumps into its own ELF header
/// at run time although libA (which defines `f`) is loaded. Incomplete repair
/// of b68ae9ac1. Likely `crates/bald-layout-dyn-select/src/selection.rs`
/// (`check_unresolved`).
#[test]
fn gnu_indirect_only_dso_provider_is_refused_under_relaxed_unresolved_policies() {
    let Some(t) = Dir::new(&["clang"]) else {
        return;
    };
    let a = t.asm("x86_64-linux-gnu", "a", ".text\n.globl f\n.type f,@function\nf: ret\n");
    let b = t.asm("x86_64-linux-gnu", "b", ".text\n.globl g\ng: ret\n");
    let main = t.asm("x86_64-linux-gnu", "main", ".text\n.globl _start\n_start: call f@PLT\n");
    ok(&t.gnu(&["-m", "elf_x86_64", "-shared", "-soname", "libA.so", s(&a), "-o", "libA.so"]), "libA");
    ok(&t.gnu(&["-m", "elf_x86_64", "-shared", "-soname", "libB.so", s(&b), "libA.so", "-o", "libB.so"]), "libB");
    let link = |extra: &[&str]| {
        let mut args = vec!["-m", "elf_x86_64", "-pie", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["-rpath-link", ".", s(&main), "libB.so", "-o", "exe"]);
        t.gnu(&args)
    };
    assert!(!link(&[]).status.success(), "the default policy already refuses it");
    for extra in [&["--warn-unresolved-symbols"][..], &["-z", "undefs"]] {
        let out = link(extra);
        assert!(!out.status.success(), "{extra:?}: GNU ld 2.44 refuses it (DSO missing from command line)");
    }
}

/// Severity: rejection.
/// GNU ld's RISC-V backend refuses label-arithmetic relocations
/// (`R_RISCV_ADD*`/`SUB*`/`SET*`) against an STT_GNU_IFUNC symbol in every
/// output kind ("relocation R_RISCV_ADD32 against STT_GNU_IFUNC symbol `f'
/// isn't supported"): static, non-PIE, PIE and shared, and for hidden as well
/// as default-visibility IFUNCs. 6781e1763 taught bald's GNU personality the
/// rule for a `-shared -Bsymbolic` library, but a static or non-PIE
/// executable (and a library's hidden IFUNC) still links, writing arithmetic
/// on the resolver's address. Incomplete repair of 6781e1763. Likely
/// `crates/bald-reloc-scan-riscv64/src/lib.rs` (IFUNC field check keyed on
/// preemption/`-Bsymbolic`).
#[test]
fn riscv64_gnu_arithmetic_ifunc_fields_are_refused_in_executables() {
    let Some(t) = Dir::new(&["clang"]) else {
        return;
    };
    let object = t.asm(
        "riscv64-linux-gnu",
        "ifunc",
        ".text\n.globl f, _start\n.type f,@gnu_indirect_function\nf: ret\n_start: ret\n\
         .data\nfield: .reloc field,R_RISCV_ADD32,f\n.dword 0\n",
    );
    for mode in ["-static", "-no-pie"] {
        let out = t.gnu(&["-m", "elf64lriscv", mode, s(&object), "-o", "exe"]);
        assert!(!out.status.success(), "{mode}: GNU ld 2.44 refuses R_RISCV_ADD32 against an IFUNC");
        assert!(String::from_utf8_lossy(&out.stderr).contains("R_RISCV_ADD32"), "{out:?}");
    }
}

/// Severity: rejection.
/// LLD 23 treats a defined non-default `foo@V1` and a defined default
/// `foo@@V1` of the same version as the same symbol, so two different
/// definitions are "duplicate symbol: foo@@V1" (GNU ld 2.44 refuses them too).
/// Since cb9a905a4 bald's ld.lld personality keeps the two definitions
/// independent and links a library whose `.dynsym` carries both `foo@V1` and
/// `foo@@V1` at different addresses, two definitions of one version of
/// `foo` for the loader to choose between. Over-reach of cb9a905a4. Likely
/// `crates/bald-resolve-symver/src/lib.rs` (`fold_versions`, LLD branch of
/// `merged_explicit`).
#[test]
fn lld_explicit_and_default_definitions_of_one_version_are_duplicates() {
    let Some(t) = Dir::new(&["clang"]) else {
        return;
    };
    std::fs::write(t.path("v.map"), "V1 { global: foo; };\n").unwrap();
    let old = t.asm("x86_64-linux-gnu", "old", ".text\n.globl a1\na1: ret\n.symver a1, foo@V1\n");
    let new = t.asm("x86_64-linux-gnu", "new", ".text\n.globl a2\na2: nop\n ret\n.symver a2, foo@@V1\n");
    let out = t.lld(&["-shared", "--version-script=v.map", s(&old), s(&new), "-o", "lib.so"]);
    assert!(!out.status.success(), "LLD 23 reports duplicate symbol: foo@@V1");
    assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate symbol"), "{out:?}");
}

/// Severity: wrong-output.
/// LLD 23 resolves an absolute relocation against an STT_TLS symbol to the
/// symbol's offset in the TLS segment, in allocated sections as in debug
/// info: `.quad t0` with `t0` 4 bytes into `.tdata` holds 4 in a static,
/// non-PIE or PIE executable (and needs no dynamic relocation in a PIE).
/// bald's ld.lld personality writes the offset only in non-allocated
/// sections (backlog X15-2); in `.data` it writes the template's virtual
/// address (and an `R_*_RELATIVE` in a PIE), GNU ld's choice, on x86-64,
/// AArch64 and RISC-V alike. Incomplete repair of X15-2. Likely the per-arch
/// absolute-relocation apply paths (`crates/bald-output-apply-*`).
#[test]
fn lld_absolute_word_against_tls_symbol_is_its_tls_offset() {
    let Some(t) = Dir::new(&["clang", "llvm-objdump"]) else {
        return;
    };
    let object = t.asm(
        "x86_64-linux-gnu",
        "tls",
        ".globl _start\n.text\n_start: nop\n.section .tdata,\"awT\",@progbits\n.long 5\n.globl t0\nt0: .long 0\n\
         .data\n.quad t0\n",
    );
    ok(&t.lld(&["-static", s(&object), "-o", "exe"]), "link");
    assert_eq!(t.first_word("exe", ".data"), 4, "LLD 23 writes t0's TLS offset");
}
