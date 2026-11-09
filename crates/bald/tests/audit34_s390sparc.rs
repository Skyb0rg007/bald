#![cfg(target_os = "linux")]
//! Round-34 audit of the big-endian s390x and SPARC V9 ELF backends
//! (S390SPARC): PLT/GOT forms, GOT relaxations, branch and address-piece
//! relocations, TLS models and their relaxations, against GNU ld 2.44
//! (`s390x-linux-gnu-ld`, `sparc64-linux-gnu-ld`) and LLD 23. Objects are
//! assembled with clang's SPARC assembler; relocation types its assembler
//! cannot spell are written with a placeholder and retyped in the object.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const R_SPARC_HI22: u32 = 9;
const R_SPARC_WDISP16: u32 = 40;
const R_SPARC_H34: u32 = 85;
const R_SPARC_WDISP10: u32 = 88;

struct Fixture(tempfile::TempDir, &'static str, &'static str);

impl Fixture {
    fn new() -> Option<Self> {
        Self::for_target("sparc64-linux-gnu", "elf64_sparc")
    }

    fn s390x() -> Option<Self> {
        Self::for_target("s390x-linux-gnu", "elf64_s390")
    }

    fn for_target(target: &'static str, emulation: &'static str) -> Option<Self> {
        if !available("clang") || !available(readelf()) {
            eprintln!("skip: clang or readelf unavailable");
            return None;
        }
        let t = Self(tempfile::tempdir().unwrap(), target, emulation);
        let probe = t.path("probe.s");
        std::fs::write(&probe, ".text\n").unwrap();
        let out = Command::new("clang")
            .arg(format!("--target={target}"))
            .arg("-c")
            .arg(&probe)
            .arg("-o")
            .arg(t.path("probe.o"))
            .output()
            .unwrap();
        if !out.status.success() {
            eprintln!("skip: clang {target} assembler unavailable");
            return None;
        }
        std::os::unix::fs::symlink(bald_executable(), t.path("ld")).unwrap();
        Some(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn assemble(&self, name: &str, source: &str) -> PathBuf {
        let src = self.path(&format!("{name}.s"));
        std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
        let obj = self.path(&format!("{name}.o"));
        let out = Command::new("clang")
            .arg(format!("--target={}", self.1))
            .arg("-c")
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(out.status.success(), "clang: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald in its GNU personality (`ld`).
    fn link(&self, args: &[&str]) -> Output {
        Command::new(self.path("ld"))
            .current_dir(self.0.path())
            .env("BALD_CACHE", "0")
            .args(["-m", self.2])
            .args(args)
            .output()
            .unwrap()
    }

    fn linked(&self, args: &[&str]) {
        let out = self.link(args);
        assert!(out.status.success(), "bald (ld) {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn word_at(&self, image: &str, address: u64) -> u32 {
        u32::from_be_bytes(self.bytes_at(image, address, 4).try_into().unwrap())
    }

    fn bytes_at(&self, image: &str, address: u64, len: usize) -> Vec<u8> {
        read_at_va(&self.path(image), address, len)
    }

    fn symbol(&self, image: &str, symbol: &str) -> u64 {
        sym_addr(&self.path(image), symbol)
    }

    fn readelf(&self, args: &[&str], image: &str) -> String {
        readelf_stdout(args, &self.path(image))
    }
}

/// Rewrite every relocation of type `from` in the big-endian ELF64 object
/// to type `to` (the low eight bits of `r_info`, SPARC's type field).
fn retype(object: &Path, from: u32, to: u32) {
    let mut bytes = std::fs::read(object).unwrap();
    let be64 = |b: &[u8], at: usize| u64::from_be_bytes(b[at..at + 8].try_into().unwrap());
    let be32 = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
    let be16 = |b: &[u8], at: usize| u16::from_be_bytes(b[at..at + 2].try_into().unwrap());
    let shoff = be64(&bytes, 0x28) as usize;
    let shentsize = be16(&bytes, 0x3a) as usize;
    let shnum = be16(&bytes, 0x3c) as usize;
    let mut changed = 0;
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        if be32(&bytes, header + 4) != 4 {
            continue;
        }
        let offset = be64(&bytes, header + 0x18) as usize;
        let size = be64(&bytes, header + 0x20) as usize;
        for entry in (offset..offset + size).step_by(24) {
            let info = be64(&bytes, entry + 8);
            if info & 0xff == u64::from(from) {
                let info = (info & !0xff) | u64::from(to);
                bytes[entry + 8..entry + 16].copy_from_slice(&info.to_be_bytes());
                changed += 1;
            }
        }
    }
    assert!(changed > 0, "no relocation of type {from} in {}", object.display());
    std::fs::write(object, bytes).unwrap();
}

/// Severity: rejection (valid link refused).
///
/// Rule: GNU ld 2.44 (`sparc64-linux-gnu-ld -shared`) gives an
/// `R_SPARC_8`/`R_SPARC_16` data field naming a preemptible definition of
/// the library a symbolic `R_SPARC_8`/`R_SPARC_16` dynamic relocation: the
/// loader writes the field, so the link-time address is never range-checked
/// (and glibc's sparc64 `elf_machine_rela` applies both types). bald emits
/// the same symbolic record for `.half gfn` when the address happens to fit,
/// but range-checks the link-time address first, so with `-Ttext=0x12345678`
/// both fields are refused ("relocation R_SPARC_8 against `gfn` is out of
/// range"). The same check also refuses `R_SPARC_32` and `%hi` pieces above
/// 4 GiB that the loader would fill.
///
/// Repro: `.globl gfn; gfn: retl; nop` and `.data; .byte gfn; .half gfn`,
/// `ld -shared -Ttext=0x12345678`.
///
/// Offender: crates/bald-output-apply-sparc64/src/lib.rs `apply_section`
/// (`absolute_field` checks a loader-bound field's link-time value).
#[test]
fn a34_s390sparc_01_gnu_shared_narrow_words_naming_preemptible_definitions_link() {
    let Some(t) = Fixture::new() else { return };
    let obj = t.assemble(
        "narrow",
        ".text\n.globl gfn\n.type gfn,#function\ngfn:\n retl\n nop\n\
         .data\n.globl gd\ngd:\n.byte gfn\n.byte 0\n.half gfn\n",
    );
    let obj = obj.to_str().unwrap();
    t.linked(&["-shared", "-Ttext=0x12345678", "-o", "narrow.so", obj]);
    let relocs = t.readelf(&["-rW"], "narrow.so");
    for kind in ["R_SPARC_8", "R_SPARC_16"] {
        assert!(
            relocs.lines().any(|line| line.contains(kind) && line.contains("gfn")),
            "expected a symbolic {kind} against gfn:\n{relocs}"
        );
    }
}

/// Severity: rejection (valid link refused).
///
/// Rule: GNU ld 2.44 applies `R_SPARC_H34` (85: `sethi %h34(x)`, bits 33:12
/// of an address below 2^34, the medium/low-34 code model) and
/// `R_SPARC_WDISP10` (88: the 10-bit word displacement of the SPARC T4
/// compare-and-branch `cwbe`/`cxbne`/..., split into bits 20:19 and 12:5).
/// bald refuses both ("R_SPARC_H34 is not supported for sparc64",
/// "R_SPARC_<88> is not supported"). LLD 23 does not implement either.
///
/// Repro: `sethi %h34(far), %g1` and `cwbe %o1, %o2, tgt` (GNU as
/// `-Av9v`), linked by `ld`; GNU ld 2.44 writes `sethi 0x200` for
/// far = 0x2000cc and `cwbe` with displacement 4 words.
///
/// Offender: crates/bald-reloc-scan-sparc64/src/lib.rs `scan` (unsupported
/// arm), crates/bald-output-apply-sparc64/src/lib.rs `apply_section`.
#[test]
fn a34_s390sparc_02_h34_and_wdisp10_are_applied() {
    let Some(t) = Fixture::new() else { return };
    let obj = t.assemble(
        "h34",
        ".text\n.globl _start\n_start:\n.reloc ., R_SPARC_HI22, far\n sethi 0, %g1\n\
         .reloc ., R_SPARC_WDISP16, tgt\n .word 0x12c2400a\n nop\n retl\n nop\n\
         .globl tgt\ntgt:\n retl\n nop\n.data\n.globl far\nfar:\n.xword 0\n",
    );
    retype(&obj, R_SPARC_HI22, R_SPARC_H34);
    retype(&obj, R_SPARC_WDISP16, R_SPARC_WDISP10);
    t.linked(&["-static", "-o", "h34", obj.to_str().unwrap()]);
    let start = t.symbol("h34", "_start");
    let far = t.symbol("h34", "far");
    let tgt = t.symbol("h34", "tgt");
    assert_eq!(t.word_at("h34", start), 0x0300_0000 | (far >> 12) as u32, "sethi %h34(far)");
    let disp = (tgt - (start + 4)) >> 2;
    let field = (((disp >> 8) & 3) << 19 | (disp & 0xff) << 5) as u32;
    assert_eq!(t.word_at("h34", start + 4), 0x12c2_400a | field, "cwbe displacement");
}

/// Severity: rejection (valid link refused).
///
/// Rule: GNU ld 2.44 links local-exec TLS code (`%tle_hix22`/`%tle_lox10`)
/// into a shared library: each instruction gets a symbol-less
/// `R_SPARC_TLS_LE_HIX22`/`R_SPARC_TLS_LE_LOX10` dynamic relocation whose
/// addend is the offset in the library's TLS block (`DT_TEXTREL`), which
/// glibc's sparc64 loader applies against the static TLS block. bald
/// refuses the link ("R_SPARC_TLS_LE_HIX22 against `tv` cannot be used in
/// a shared library"); its compatibility notes list no such restriction for
/// SPARC (only for s390x `TLS_LE32/64`).
///
/// Repro: `sethi %tle_hix22(tv), %g1; xor %g1, %tle_lox10(tv), %g1` with
/// `tv` in `.tbss`, `ld -shared`.
///
/// Offender: crates/bald-reloc-scan-sparc64/src/lib.rs `scan`
/// (`R_SPARC_TLS_LE_HIX22 | R_SPARC_TLS_LE_LOX10 if shared`).
#[test]
fn a34_s390sparc_03_gnu_shared_local_exec_keeps_dynamic_tls_le_relocations() {
    let Some(t) = Fixture::new() else { return };
    let obj = t.assemble(
        "le",
        ".text\n.globl f\n.type f,#function\nf:\n sethi %tle_hix22(tv), %g1\n\
         xor %g1, %tle_lox10(tv), %g1\n retl\n ld [%g7 + %g1], %o0\n\
         .section .tbss,\"awT\",@nobits\n.globl tv\n.type tv,#tls_object\n.size tv,4\ntv:\n.skip 4\n",
    );
    t.linked(&["-shared", "-o", "le.so", obj.to_str().unwrap()]);
    let relocs = t.readelf(&["-rW"], "le.so");
    for kind in ["R_SPARC_TLS_LE_HIX22", "R_SPARC_TLS_LE_LOX10"] {
        assert!(relocs.contains(kind), "expected a dynamic {kind}:\n{relocs}");
    }
}

/// Severity: wrong-output (low).
///
/// Rule: GNU ld 2.44 relaxes initial-exec TLS of a thread-local the
/// executable itself defines to local-exec (`sparc_elf_tls_transition`):
/// `sethi %tie_hi22(x)` becomes `sethi %hix(tpoff)`, the `add
/// %tie_lo10(x)` becomes `xor` with `%lox(tpoff)`, and the `ldx [...],
/// %rd, %tie_ldx(x)` becomes `nop` (rs2 == rd) or `mov %rs2, %rd`, so no
/// TP-offset GOT slot is needed (static `.got` is 8 bytes, bald's 16). bald
/// keeps the GOT load, as it does in no other target whose GNU ld relaxes
/// this (bald relaxes the sparc64 general-dynamic form to local-exec).
///
/// Repro: `sethi %tie_hi22(tv), %g1; add %g1, %tie_lo10(tv), %g1;
/// ldx [%l7 + %g1], %g1, %tie_ldx(tv); add %g7, %g1, %o0, %tie_add(tv)`
/// with `tv` in the executable's `.tbss`, `ld -static`.
///
/// Offender: crates/bald-reloc-scan-sparc64/src/lib.rs (`R_SPARC_TLS_IE_HI22
/// => out.tp_offset(s)`), crates/bald-output-apply-sparc64/src/lib.rs
/// (`R_SPARC_TLS_IE_*` arms; `R_SPARC_TLS_IE_LD`/`LDX` left as markers).
#[test]
fn a34_s390sparc_04_gnu_initial_exec_relaxes_to_local_exec_in_executables() {
    let Some(t) = Fixture::new() else { return };
    let obj = t.assemble(
        "ie",
        ".text\n.globl _start\n.type _start,#function\n_start:\n\
         sethi %tie_hi22(tv), %g1\n add %g1, %tie_lo10(tv), %g1\n\
         ldx [%l7 + %g1], %g1, %tie_ldx(tv)\n add %g7, %g1, %o0, %tie_add(tv)\n\
         retl\n nop\n\
         .section .tbss,\"awT\",@nobits\n.globl tv\n.type tv,#tls_object\n.size tv,4\ntv:\n.skip 4\n",
    );
    t.linked(&["-static", "-o", "ie", obj.to_str().unwrap()]);
    let start = t.symbol("ie", "_start");
    let lo10 = t.word_at("ie", start + 4);
    let ldx = t.word_at("ie", start + 8);
    // op = 2, op3 = 3 (xor), i = 1.
    assert_eq!(lo10 & 0xc1f8_2000, 0x8018_2000, "%tie_lo10 add becomes xor %lox(tpoff): {lo10:#010x}");
    assert_eq!(ldx, 0x0100_0000, "the TP-offset load becomes a nop: {ldx:#010x}");
}

/// Severity: wrong-output (run time: a weak test reads non-null).
///
/// Rule: GNU ld 2.44 (`elf_s390_relocate_section`, `R_390_PC32DBL`) rewrites
/// `larl %rN, w` naming an undefined weak symbol that will certainly resolve
/// to zero (any executable, or a non-default-visibility symbol in a shared
/// library) into `lay %rN, 0` (`e3 N0 00 00 00 71`), so the register holds
/// 0 wherever the image is loaded (and `brasl` to it into a `jg .+2` trap).
/// GCC emits `larl` for hidden weak symbols in `-fPIC` code, which is why
/// binutils added the rewrite. bald's GNU personality keeps `larl` with the
/// link-time distance to address 0, which in a shared library yields the
/// load base at run time, so `if (&w)` is taken (LLD 23, and bald's ld.lld
/// personality, behave the same way).
///
/// Repro: `.weak w; .hidden w; getw: larl %r2, w; br %r14`, `ld -shared`.
///
/// Offender: crates/bald-output-apply-s390x/src/lib.rs `apply`
/// (`R_390_PC32DBL` arm) and site.rs `apply_site` (no undefined-weak rewrite).
#[test]
fn a34_s390sparc_05_gnu_larl_of_a_hidden_undefined_weak_symbol_loads_zero() {
    let Some(t) = Fixture::s390x() else { return };
    let obj = t.assemble(
        "weak",
        ".text\n.weak w\n.hidden w\n.globl getw\n.type getw,@function\ngetw:\n larl %r2, w\n br %r14\n",
    );
    t.linked(&["-shared", "-o", "weak.so", obj.to_str().unwrap()]);
    let getw = t.symbol("weak.so", "getw");
    assert_eq!(
        t.bytes_at("weak.so", getw, 6),
        [0xe3, 0x20, 0x00, 0x00, 0x00, 0x71],
        "larl of an undefined weak becomes lay %r2, 0"
    );
}
