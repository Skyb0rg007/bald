#![cfg(target_os = "linux")]
//! Audit 34, PREEMPTRUN (round 13, strict criteria): which definition a
//! reference binds to at run time. Programs made of an executable, two
//! libraries and an `LD_PRELOAD`ed library that all define the same
//! functions, weak functions, data, arrays, weak data, COMMON, thread-locals
//! (GD and IE), weak aliases and `--defsym` aliases, referenced from every
//! module by calls, `-fno-plt` calls, GOT loads, data words and
//! same-translation-unit references, linked with `-Bsymbolic`,
//! `-Bsymbolic-functions`, `-Bsymbolic-non-weak(-functions)`,
//! `--dynamic-list`, `--dynamic-list-data`, `--export-dynamic-symbol(-list)`,
//! version scripts, `--exclude-libs`, `-z interpose`, and compiled with
//! default/protected/hidden visibility, protected or hidden references and
//! `-fno-semantic-interposition`, on 13 targets under qemu-user (glibc 2.39
//! cross sysroots), compared with GNU ld 2.44 and LLD 23.1.1. Each test is
//! a minimized divergence that needs no sysroot: it shows the dynamic
//! records the loader acts on.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).unwrap();
        Self { _tmp: tmp, dir }
    }

    fn yaml(&self, name: &str, source: &str) -> String {
        let yaml = self.dir.join(format!("{name}.yaml"));
        std::fs::write(&yaml, source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("yaml2obj").arg(&yaml).arg("-o").arg(self.dir.join(&obj)).output().unwrap();
        assert!(out.status.success(), "yaml2obj: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    fn link(&self, args: &[&str]) {
        let out = Command::new(self.dir.join("ld"))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap();
        assert!(out.status.success(), "ld {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn dynamic_relocations(&self, image: &str) -> String {
        let out = Command::new("llvm-readelf").arg("-rW").arg(self.dir.join(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// GNU as 2.42 output for `la.tls.desc $a0, t` (in `get_desc`) and
/// `la.tls.ie $t0, t` (in `get_ie`), both relaxable (`R_LARCH_RELAX`), the
/// way GCC 14 `-mtls-dialect=desc` and `-ftls-model=initial-exec` units
/// reach one thread-local.
const LOONGARCH_DESC_AND_IE: &str = "\
--- !ELF
FileHeader:
  Class:           ELFCLASS64
  Data:            ELFDATA2LSB
  Type:            ET_REL
  Machine:         EM_LOONGARCH
  Flags:           [ EF_LOONGARCH_ABI_DOUBLE_FLOAT, EF_LOONGARCH_OBJABI_V1 ]
Sections:
  - Name:            .text
    Type:            SHT_PROGBITS
    Flags:           [ SHF_ALLOC, SHF_EXECINSTR ]
    AddressAlign:    0x4
    Content:         63C0FF026120C0290400001A8400C0028100C0282100004C840808386120C0286340C0022000004C0C00001A8C01C028840908382000004C
  - Name:            .tdata
    Type:            SHT_PROGBITS
    Flags:           [ SHF_WRITE, SHF_ALLOC, SHF_TLS ]
    AddressAlign:    0x4
    Content:         '05000000'
  - Name:            .rela.text
    Type:            SHT_RELA
    Flags:           [ SHF_INFO_LINK ]
    Link:            .symtab
    AddressAlign:    0x8
    Info:            .text
    Relocations:
      - Offset:          0x8
        Symbol:          t
        Type:            R_LARCH_TLS_DESC_PC_HI20
      - Offset:          0x8
        Type:            R_LARCH_RELAX
      - Offset:          0xC
        Symbol:          t
        Type:            R_LARCH_TLS_DESC_PC_LO12
      - Offset:          0xC
        Type:            R_LARCH_RELAX
      - Offset:          0x10
        Symbol:          t
        Type:            R_LARCH_TLS_DESC_LD
      - Offset:          0x10
        Type:            R_LARCH_RELAX
      - Offset:          0x14
        Symbol:          t
        Type:            R_LARCH_TLS_DESC_CALL
      - Offset:          0x14
        Type:            R_LARCH_RELAX
      - Offset:          0x28
        Symbol:          t
        Type:            R_LARCH_TLS_IE_PC_HI20
      - Offset:          0x28
        Type:            R_LARCH_RELAX
      - Offset:          0x2C
        Symbol:          t
        Type:            R_LARCH_TLS_IE_PC_LO12
      - Offset:          0x2C
        Type:            R_LARCH_RELAX
Symbols:
  - Name:            get_desc
    Type:            STT_FUNC
    Section:         .text
    Binding:         STB_GLOBAL
  - Name:            t
    Type:            STT_TLS
    Section:         .tdata
    Binding:         STB_GLOBAL
    Size:            0x4
  - Name:            get_ie
    Type:            STT_FUNC
    Section:         .text
    Binding:         STB_GLOBAL
    Value:           0x28
...
";

/// Severity: wrong-output (run time: the loader refuses the library).
/// Category C (a real consumer, glibc 2.39's LoongArch `ld.so`, rejects the
/// output that GNU ld 2.44 makes loadable).
///
/// Reference rule: GNU ld 2.44's LoongArch backend (`elfnn-loongarch.c`,
/// `loongarch_can_trans_tls` / the GOT_TLS_IE merge in `check_relocs`)
/// rewrites a relaxable TLS-descriptor sequence (`la.tls.desc`, i.e.
/// `R_LARCH_TLS_DESC_PC_HI20/PC_LO12/LD/CALL` + `R_LARCH_RELAX`) into an
/// initial-exec GOT load whenever the same thread-local also has an
/// initial-exec reference in the output, even with `-shared` (and even
/// with `--no-relax`): the library carries only `R_LARCH_TLS_TPREL64 t`
/// and no `R_LARCH_TLS_DESC64`. (RISC-V and LLD 23 keep the descriptor;
/// this is the LoongArch GNU backend rule.)
///
/// bald in GNU mode keeps the descriptor (`R_LARCH_TLS_DESC64 t`) next to
/// the IE slot's `R_LARCH_TLS_TPREL64 t`. glibc 2.39 (Ubuntu 24.04's
/// LoongArch cross sysroot; TLS descriptors arrived in glibc 2.40) refuses
/// to load such a library: in the PREEMPTRUN matrix every program whose
/// libraries mix GCC 14 `-mtls-dialect=desc` and `-ftls-model=initial-exec`
/// units runs with GNU ld 2.44 and dies with bald, under qemu-loongarch64:
/// `error while loading shared libraries: lib2.so: unexpected reloc type
/// 0x0e`.
///
/// Repro: `ld -shared -o x.so t.o` with the object above.
///
/// Offender: `crates/bald-reloc-scan-loongarch64/src/lib.rs` `tlsdesc_form`
/// (`shared` always selects `TlsDescForm::Descriptor`; the decision has no
/// view of a co-existing IE reference), used by
/// `crates/bald-layout-relax-loongarch64` and
/// `crates/bald-output-apply-loongarch64`.
#[test]
fn a34_preemptrun_01_loongarch_shared_desc_with_ie_reference_becomes_ie() {
    if !have("yaml2obj") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.yaml("t", LOONGARCH_DESC_AND_IE);
    case.link(&["-shared", "-o", "x.so", &obj]);
    let relocs = case.dynamic_relocations("x.so");
    assert!(relocs.contains("R_LARCH_TLS_TPREL64"), "the IE slot is missing:\n{relocs}");
    assert!(
        !relocs.contains("R_LARCH_TLS_DESC64"),
        "GNU ld 2.44 turns the descriptor into the IE load (only R_LARCH_TLS_TPREL64 t); \
         bald keeps R_LARCH_TLS_DESC64, which glibc 2.39 refuses to load:\n{relocs}"
    );
}
