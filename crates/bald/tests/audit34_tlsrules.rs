#![cfg(target_os = "linux")]
//! Audit 34, TLSRULES (round 14, strict criteria): GNU ld 2.44's
//! per-back-end thread-local rules. A run-time matrix links one program
//! (an executable and a shared library whose thread-locals — exported,
//! interposed by the executable, hidden, protected, static, `.tbss`, an
//! array element, and one the executable defines — are reached from
//! units compiled for GD, LD, IE, LE and TLS descriptors, alone and in
//! every combination for the same symbol) with each of default,
//! `-Bsymbolic`, `-Bsymbolic-functions`, `--dynamic-list`, a `local: *`
//! version script, `-z now` and `--no-relax`, as PIE and non-PIE, on
//! x86-64, i386, AArch64, ARM, RISC-V 64, ppc64le, ppc64, ppc32, s390x,
//! sparc64, LoongArch64 and m68k. Four threads check every value and
//! `&var` identity under qemu-user with glibc 2.39 sysroots, against GNU
//! ld 2.44 (bald as `ld`) and LLD 23.1.1 (bald as `ld.lld`). Each test is
//! a minimized divergence that needs no sysroot: it shows the dynamic
//! records the loader acts on.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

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

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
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

/// clang 18 `-fPIC -O1` for `__thread int I = 6; int *get(void) { return
/// &I; }` on armv7a-linux-gnueabihf: a general-dynamic access to the
/// library's own exported thread-local.
const ARM_GD_OWN_TLS: &str = "\
\t.syntax unified
\t.text
\t.globl get
\t.type get,%function
\t.code 32
get:
\tpush {r11, lr}
\tldr r0, .LCPI0_0
.LPC0_0:
\tadd r0, pc, r0
\tbl __tls_get_addr
\tpop {r11, pc}
.LCPI0_0:
.Ltmp0:
\t.long I(TLSGD)-((.LPC0_0+8)-.Ltmp0)
\t.type I,%object
\t.section .tdata,\"awT\",%progbits
\t.globl I
\t.p2align 2
I:
\t.long 6
\t.size I, 4
";

/// Severity: wrong-output (run time: the library reads the executable's
/// thread-local instead of its own). Category A.
///
/// Reference rule: GNU ld 2.44's ARM back end (`elf32-arm.c`,
/// `elf32_arm_final_link_relocate`, `R_ARM_TLS_GD32`/`IE32`/`GOTDESC`)
/// writes the GOT's TLS records against the symbol only when
/// `!SYMBOL_REFERENCES_LOCAL (info, h)`. With `--dynamic-list` that does
/// not list the thread-local, with `--dynamic-list-data` (which marks only
/// STT_OBJECT/STT_COMMON dynamic) and with `-Bsymbolic-functions`,
/// `SYMBOLIC_BIND` holds for an exported STT_TLS symbol, so GNU ld binds
/// the library's references locally: one symbol-less `R_ARM_TLS_DTPMOD32`
/// and the offset in the GOT, no `R_ARM_TLS_DTPOFF32 I`. (bald's own
/// documentation, docs/compatibility.md "Dynamic lists", also says it
/// binds unlisted thread-locals directly "in both modes".)
///
/// bald in GNU mode keeps `R_ARM_TLS_DTPMOD32 I` + `R_ARM_TLS_DTPOFF32 I`
/// (IE: `R_ARM_TLS_TPOFF32 I`), so an executable that defines its own `I`
/// interposes it. In the TLSRULES matrix (armhf, qemu-arm, glibc 2.39,
/// clang 18; the library defines `I = 6`, the executable `I = 100`), every
/// GD, IE and mixed configuration under `--dynamic-list`/`-Bsymbolic-
/// functions` runs with the library reading its own `I` (`6`, a distinct
/// address per thread from the executable's) when linked by GNU ld 2.44,
/// and reading the executable's `I` (`100`, same address) when linked by
/// bald; writes through the library's code clobber the executable's
/// variable. (A34-TLSRUN noted the `-Bsymbolic-functions` case as a
/// GNU-only ARM choice and did not file it; the `--dynamic-list` forms are
/// the same back-end rule.)
///
/// Repro: `ld -shared --dynamic-list=dl -o x.so t.o` with `dl` =
/// `{ get; };`, and likewise `--dynamic-list-data`.
///
/// Offender: `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (the GNU STT_TLS branch: `local_tls` lists
/// PPC, PPC64, m68k and LoongArch-with-a-list, not `EM_ARM`).
#[test]
fn a34_tlsrules_01_arm_gnu_dynamic_list_binds_unlisted_tls_locally() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm("armv7a-linux-gnueabihf", "t", ARM_GD_OWN_TLS);
    case.write("dl", "{ get; };\n");
    for (image, option) in [("list.so", "--dynamic-list=dl"), ("data.so", "--dynamic-list-data")] {
        case.link(&["-shared", option, "-o", image, &obj]);
        let relocs = case.dynamic_relocations(image);
        assert!(relocs.contains("R_ARM_TLS_DTPMOD32"), "{option}: the GD slot is missing:\n{relocs}");
        let symbolic: Vec<&str> =
            relocs.lines().filter(|line| line.contains("R_ARM_TLS_") && line.trim_end().ends_with(" I")).collect();
        assert!(
            symbolic.is_empty(),
            "{option}: GNU ld 2.44 binds the library's own exported thread-local locally on ARM \
             (one symbol-less R_ARM_TLS_DTPMOD32); bald leaves it interposable: {symbolic:?}\n{relocs}"
        );
    }
}

impl Case {
    fn yaml(&self, name: &str, source: &str) -> String {
        self.write(&format!("{name}.yaml"), source);
        let obj = format!("{name}.o");
        let out = Command::new("yaml2obj")
            .arg(self.dir.join(format!("{name}.yaml")))
            .arg("-o")
            .arg(self.dir.join(&obj))
            .output()
            .unwrap();
        assert!(out.status.success(), "yaml2obj: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    fn disassemble(&self, image: &str) -> String {
        let out =
            Command::new("llvm-objdump").args(["-d", "--no-show-raw-insn"]).arg(self.dir.join(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

/// GNU as 2.44 output for `get: la.tls.desc $a0, U; add.d $a0, $a0, $tp;
/// ret` with `.weak U` / `.type U, @tls_object` and no definition of `U`:
/// a relaxable TLS-descriptor access (GCC 14 `-mtls-dialect=desc`) to an
/// undefined weak thread-local.
const LOONGARCH_DESC_UNDEF_WEAK: &str = "\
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
    Content:         0400001A8400C0028100C0282100004C848810002000004C
  - Name:            .rela.text
    Type:            SHT_RELA
    Flags:           [ SHF_INFO_LINK ]
    Link:            .symtab
    AddressAlign:    0x8
    Info:            .text
    Relocations:
      - Symbol:          U
        Type:            R_LARCH_TLS_DESC_PC_HI20
      - Type:            R_LARCH_RELAX
      - Offset:          0x4
        Symbol:          U
        Type:            R_LARCH_TLS_DESC_PC_LO12
      - Offset:          0x4
        Type:            R_LARCH_RELAX
      - Offset:          0x8
        Symbol:          U
        Type:            R_LARCH_TLS_DESC_LD
      - Offset:          0x8
        Type:            R_LARCH_RELAX
      - Offset:          0xC
        Symbol:          U
        Type:            R_LARCH_TLS_DESC_CALL
      - Offset:          0xC
        Type:            R_LARCH_RELAX
Symbols:
  - Name:            get
    Type:            STT_FUNC
    Section:         .text
    Binding:         STB_GLOBAL
  - Name:            U
    Type:            STT_TLS
    Binding:         STB_WEAK
...
";

/// A LoongArch object defining only `int dummy;`, linked into the shared
/// library the executable is linked against (it does not define `U`).
const LOONGARCH_DUMMY_DATA: &str = "\
--- !ELF
FileHeader:
  Class:           ELFCLASS64
  Data:            ELFDATA2LSB
  Type:            ET_REL
  Machine:         EM_LOONGARCH
  Flags:           [ EF_LOONGARCH_ABI_DOUBLE_FLOAT, EF_LOONGARCH_OBJABI_V1 ]
Sections:
  - Name:            .data
    Type:            SHT_PROGBITS
    Flags:           [ SHF_WRITE, SHF_ALLOC ]
    AddressAlign:    0x4
    Content:         '00000000'
Symbols:
  - Name:            dummy
    Section:         .data
    Binding:         STB_GLOBAL
...
";

/// Severity: wrong-output (run time: SIGSEGV). Category A.
///
/// Reference rule: an executable's TLS-descriptor access to a thread-local
/// the loader binds (here an undefined weak one in a dynamic link, which
/// the executable exports so a library loaded at run time can define it)
/// relaxes to the initial-exec GOT load `pcalau12i $a0,
/// %ie_pc_hi20(U); ld.d $a0, $a0, %ie_pc_lo12(U)` with a
/// `R_LARCH_TLS_TPREL64 U` slot (LLD 23; GNU ld 2.44 keeps the descriptor
/// for an undefined weak, `loongarch_can_trans_tls`). Either way the
/// address of the GOT slot must be formed before the load.
///
/// bald (both personalities) plans the relaxation as local-exec — the
/// relaxation planner's `interposable` (`Definition::Dynamic` or the
/// preemptible set) is false for the undefined weak symbol — and deletes
/// the `pcalau12i` and `addi.d`, while the scan and the writer
/// (`tls_loader_bound`, `GF_INTERPOSABLE`) emit the initial-exec form:
/// the output is `ld.d $a0, $a0, <lo12 of the GOT slot>` with no
/// `pcalau12i`, a load through whatever `$a0` held. Under qemu-loongarch64
/// with glibc 2.39, an executable whose `get()` does this and that is
/// linked against a `libd.so` without `U` but run against one defining
/// `__thread int U = 42` prints `U=42` when linked by LLD 23 and dies with
/// SIGSEGV when linked by bald as `ld.lld` or as `ld` (GNU ld 2.44's
/// program needs a loader with LoongArch TLS descriptors).
///
/// Repro: `ld -pie -e get -o a.out g.o libd.so` with the objects above.
///
/// Offender: `crates/bald-layout-relax-loongarch64/src/lib.rs`
/// `Section::interposable` (used for `R_LARCH_TLS_DESC_PC_HI20/PC_LO12/LD`
/// via `tlsdesc_form`) disagreeing with
/// `crates/bald-output-apply-loongarch64/src/lib.rs` (`interposable` =
/// `Layout::tls_loader_bound`) and the scan.
#[test]
fn a34_tlsrules_02_loongarch_desc_to_undefined_weak_keeps_its_got_page_address() {
    if !have("yaml2obj") || !have("llvm-objdump") {
        return;
    }
    let case = Case::new();
    let get = case.yaml("g", LOONGARCH_DESC_UNDEF_WEAK);
    let dummy = case.yaml("d", LOONGARCH_DUMMY_DATA);
    case.link(&["-shared", "-soname", "libd.so", "-o", "libd.so", &dummy]);
    for output in ["-pie", "-no-pie"] {
        case.link(&[output, "-e", "get", "-o", "a.out", &get, "libd.so"]);
        let relocs = case.dynamic_relocations("a.out");
        let text = case.disassemble("a.out");
        let body: Vec<&str> = text
            .lines()
            .skip_while(|line| !line.ends_with("<get>:"))
            .skip(1)
            .take_while(|line| !line.trim().is_empty())
            .map(str::trim)
            .collect();
        if relocs.contains("R_LARCH_TLS_DESC64") {
            continue; // GNU ld 2.44's form: the descriptor is kept.
        }
        let load = body.iter().position(|line| line.contains("ld.d\t$a0, $a0,"));
        assert!(
            load.is_some_and(|i| i > 0 && body[i - 1].contains("pcalau12i\t$a0,")),
            "{output}: the relaxed IE load of U's GOT slot must follow the `pcalau12i $a0` that forms \
             its page address; bald deletes it and loads through a garbage $a0:\n{body:#?}\n{relocs}"
        );
    }
}
