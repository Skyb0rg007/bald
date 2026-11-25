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
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld.lld")).unwrap();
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
        self.link_as("ld", args);
    }

    fn link_as(&self, linker: &str, args: &[&str]) {
        let out = Command::new(self.dir.join(linker))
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
    let mut no_markers = String::new();
    let mut lines = LOONGARCH_DESC_AND_IE.lines().peekable();
    while let Some(line) = lines.next() {
        if lines.peek().is_some_and(|next| next.ends_with("R_LARCH_RELAX")) {
            lines.next();
        } else {
            no_markers.push_str(line);
            no_markers.push('\n');
        }
    }
    let no_ie_markers = without_markers(LOONGARCH_DESC_AND_IE, &["0x28", "0x2C"]);
    let no_desc_markers = without_markers(LOONGARCH_DESC_AND_IE, &["0x8", "0xC", "0x10", "0x14"]);
    for (source, merged) in [
        (LOONGARCH_DESC_AND_IE, true),
        (no_markers.as_str(), false),
        (no_ie_markers.as_str(), false),
        (no_desc_markers.as_str(), true),
    ] {
        for no_relax in [false, true] {
            let case = Case::new();
            let obj = case.yaml("t", source);
            let mut args = vec!["-shared", "-o", "x.so", &obj];
            if no_relax {
                args.push("--no-relax");
            }
            case.link(&args);
            let relocs = case.dynamic_relocations("x.so");
            assert!(relocs.contains("R_LARCH_TLS_TPREL64"), "the IE slot is missing:\n{relocs}");
            assert!(
                relocs.contains("R_LARCH_TLS_DESC64") != merged,
                "GNU ld 2.44 merges only when the IE anchor carries RELAX, even with --no-relax:\n{relocs}"
            );
        }
    }
}

fn without_markers(source: &str, offsets: &[&str]) -> String {
    offsets.iter().fold(source.to_owned(), |source, offset| {
        source.replace(&format!("      - Offset:          {offset}\n        Type:            R_LARCH_RELAX\n"), "")
    })
}

#[test]
fn loongarch_mixed_tls_models_keep_lld_and_descriptor_only_policy() {
    if !have("yaml2obj") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.yaml("mixed", LOONGARCH_DESC_AND_IE);
    case.link_as("ld.lld", &["-shared", "-o", "lld.so", &obj]);
    let relocs = case.dynamic_relocations("lld.so");
    assert!(relocs.contains("R_LARCH_TLS_DESC64") && relocs.contains("R_LARCH_TLS_TPREL64"), "{relocs}");

    let (before_ie, rest) = LOONGARCH_DESC_AND_IE.split_once("      - Offset:          0x28\n").unwrap();
    let (_, symbols) = rest.split_once("Symbols:").unwrap();
    let obj = case.yaml("desc", &format!("{before_ie}Symbols:{symbols}"));
    case.link(&["-shared", "-o", "desc.so", &obj]);
    let relocs = case.dynamic_relocations("desc.so");
    assert!(relocs.contains("R_LARCH_TLS_DESC64") && !relocs.contains("R_LARCH_TLS_TPREL64"), "{relocs}");

    let weak = LOONGARCH_DESC_AND_IE.replace(
        "  - Name:            t\n    Type:            STT_TLS\n    Section:         .tdata\n    Binding:         STB_GLOBAL",
        "  - Name:            t\n    Type:            STT_TLS\n    Binding:         STB_WEAK",
    );
    let obj = case.yaml("weak", &weak);
    case.link(&["-shared", "-o", "weak.so", &obj]);
    let relocs = case.dynamic_relocations("weak.so");
    assert!(relocs.contains("R_LARCH_TLS_TPREL64") && !relocs.contains("R_LARCH_TLS_DESC64"), "{relocs}");
}

#[test]
fn loongarch_tls_ie_markers_apply_per_target_across_input_files() {
    if !have("yaml2obj") || !have("llvm-readelf") {
        return;
    }
    let no_ie = without_markers(LOONGARCH_DESC_AND_IE, &["0x28", "0x2C"]);
    let renamed = no_ie
        .replace(".text", ".text.second")
        .replace(".tdata", ".tdata.second")
        .replace("get_desc", "get_desc2")
        .replace("get_ie", "get_ie2")
        .replace(" t\n", " t2\n");
    let (sections, symbols) = LOONGARCH_DESC_AND_IE.split_once("Symbols:\n").unwrap();
    let (second_sections, second_symbols) = renamed.split_once("Symbols:\n").unwrap();
    let (_, second_sections) = second_sections.split_once("Sections:\n").unwrap();
    let together =
        format!("{sections}{second_sections}Symbols:\n{}{second_symbols}", symbols.trim_end_matches("...\n"));
    for same_file in [true, false] {
        let case = Case::new();
        let mut objects = if same_file {
            vec![case.yaml("together", &together)]
        } else {
            vec![case.yaml("first", LOONGARCH_DESC_AND_IE), case.yaml("second", &renamed)]
        };
        for reverse in [false, true] {
            if reverse {
                objects.reverse();
            }
            let mut args = vec!["-shared", "-o", "x.so"];
            args.extend(objects.iter().map(String::as_str));
            case.link(&args);
            let relocs = case.dynamic_relocations("x.so");
            let descriptors: Vec<_> = relocs.lines().filter(|line| line.contains("R_LARCH_TLS_DESC64")).collect();
            assert_eq!(descriptors.len(), 1, "{relocs}");
            assert!(descriptors[0].contains(" t2 +"), "unmarked IE target must keep its descriptor:\n{relocs}");
            assert_eq!(relocs.matches("R_LARCH_TLS_TPREL64").count(), 2, "{relocs}");
        }
    }
    let (before_ie, rest) = LOONGARCH_DESC_AND_IE.split_once("      - Offset:          0x28\n").unwrap();
    let (_, symbols) = rest.split_once("Symbols:").unwrap();
    let desc_only = format!("{before_ie}Symbols:{symbols}").replace("get_ie", "unused_ie");
    let (before_relocations, _) = LOONGARCH_DESC_AND_IE.split_once("    Relocations:\n").unwrap();
    let ie_only = format!("{before_relocations}    Relocations:\n      - Offset:          0x28\n{rest}")
        .replace("get_desc", "unused_desc")
        .replace("    Type:            STT_TLS\n    Section:         .tdata\n", "    Type:            STT_TLS\n");
    let case = Case::new();
    let desc = case.yaml("desc", &desc_only);
    let ie = case.yaml("ie", &ie_only);
    for objects in [[desc.as_str(), ie.as_str()], [ie.as_str(), desc.as_str()]] {
        case.link(&["-shared", "-o", "split.so", objects[0], objects[1]]);
        let relocs = case.dynamic_relocations("split.so");
        assert!(relocs.contains("R_LARCH_TLS_TPREL64") && !relocs.contains("R_LARCH_TLS_DESC64"), "{relocs}");
    }
}
