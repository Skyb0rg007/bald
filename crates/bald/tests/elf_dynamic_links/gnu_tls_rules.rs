#![cfg(target_os = "linux")]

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

/// GNU ld 2.44's ARM back end (`elf32-arm.c`,
/// `elf32_arm_final_link_relocate`, `R_ARM_TLS_GD32`/`IE32`/`GOTDESC`)
/// writes the GOT's TLS records against the symbol only when
/// `!SYMBOL_REFERENCES_LOCAL (info, h)`. With `--dynamic-list` that does
/// not list the thread-local, with `--dynamic-list-data` (which marks only
/// STT_OBJECT/STT_COMMON dynamic) and with `-Bsymbolic-functions`,
/// `SYMBOLIC_BIND` holds for an exported STT_TLS symbol, so GNU ld binds
/// the library's references locally: one symbol-less `R_ARM_TLS_DTPMOD32`
/// and the offset in the GOT, no `R_ARM_TLS_DTPOFF32 I`.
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

/// an executable's TLS-descriptor access to a thread-local the loader
/// binds (here an undefined weak one in a dynamic link, which the
/// executable exports so a library loaded at run time can define it)
/// relaxes to the initial-exec GOT load `pcalau12i $a0, %ie_pc_hi20(U);
/// ld.d $a0, $a0, %ie_pc_lo12(U)` with a `R_LARCH_TLS_TPREL64 U` slot (LLD
/// 23; GNU ld 2.44 keeps the descriptor for an undefined weak,
/// `loongarch_can_trans_tls`). Either way the address of the GOT slot must
/// be formed before the load.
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
