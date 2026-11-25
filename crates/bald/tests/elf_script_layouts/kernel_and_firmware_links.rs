#![cfg(target_os = "linux")]
//! Kernel, bootloader and firmware links (Linux modules/vmlinux/vDSO, EFI
//! applications, EDK2, x86 real-mode setup) where bald's GNU personality
//! diverges from GNU ld (round 10).
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::{Command, Output};

/// Run bald's GNU personality (`ld`) in `t` with `args`.
fn bald(t: &TestDir, args: &[&str]) -> Output {
    let linker = t.path("ld");
    if !linker.exists() {
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    }
    Command::new(&linker).env("BALD_CACHE", "0").current_dir(t.dir.path()).args(args).output().expect("run bald")
}

/// The `Flg` column of output section `name` in `image`.
fn section_flags(image: &Path, name: &str) -> String {
    let sections = readelf_stdout(&["-SW"], image);
    let line = sections
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap_or_else(|| panic!("no {name} in\n{sections}"));
    // `[Nr] Name Type Address Off Size ES Flg ...` once the index is gone.
    let fields: Vec<&str> = line.split(']').nth(1).unwrap().split_whitespace().collect();
    fields[6].to_owned()
}

/// The flags of the PT_LOAD whose address range starts at `vaddr`.
fn load_flags(image: &Path, vaddr: u64) -> String {
    let headers = readelf_stdout(&["-lW"], image);
    headers
        .lines()
        .map(str::split_whitespace)
        .map(Iterator::collect::<Vec<_>>)
        .find(|fields| {
            fields.first() == Some(&"LOAD")
                && u64::from_str_radix(fields[2].trim_start_matches("0x"), 16).ok() == Some(vaddr)
        })
        .map(|fields| fields[6..fields.len() - 1].concat())
        .unwrap_or_else(|| panic!("no LOAD at {vaddr:#x} in\n{headers}"))
}

/// EDK2's BaseTools/Scripts/GccBase.lds, as every EDK2 GCC module links.
const EDK2_GCC_BASE_LDS: &str = "SECTIONS {\n\
  . = PECOFF_HEADER_SIZE;\n\
  .text : ALIGN(CONSTANT(MAXPAGESIZE)) {\n\
    *(.text .text.* .stub .gnu.linkonce.t.*)\n\
    *(.rodata .rodata.* .gnu.linkonce.r.*)\n\
    *(.got .got.*)\n\
    *:AutoGen.obj(.data.g*Guid)\n\
  }\n\
  .data ALIGN(ALIGNOF(.text)) : ALIGN(CONSTANT(MAXPAGESIZE)) {\n\
    *(.data .data.* .gnu.linkonce.d.*)\n\
    *(.bss .bss.*)\n\
  }\n\
  .eh_frame ALIGN(CONSTANT(COMMONPAGESIZE)) : {\n\
    KEEP (*(.eh_frame))\n\
  }\n\
  .rela (INFO) : {\n\
    *(.rela .rela.*)\n\
  }\n\
  .hii : ALIGN(CONSTANT(MAXPAGESIZE)) {\n\
    KEEP (*(.hii))\n\
  }\n\
  .got : {\n\
    *(.got)\n\
  }\n\
  .build-id (INFO) : { *(.note.gnu.build-id) }\n\
  /DISCARD/ : {\n\
    *(.note.GNU-stack)\n\
    *(.gnu_debuglink)\n\
    *(.interp)\n\
    *(.dynsym)\n\
    *(.dynstr)\n\
    *(.dynamic)\n\
    *(.hash .gnu.hash)\n\
    *(.comment)\n\
    *(COMMON)\n\
  }\n\
}\n";

/// Severity: wrong-output. Input: real-script:edk2-BaseTools-Scripts-GccBase.lds.
/// GNU ld never gives an output section named `.text` SHF_WRITE
/// (`lang_process` marks it read-only unless `-N`), so EDK2's GccBase.lds,
/// whose `.text` also collects `*(.got .got.*)`, yields `.text` `AX` in a
/// code LOAD that is `R E` (GNU ld 2.44, `-pie -q --gc-sections`, no
/// `-n`, as EDK2's ARM/AArch64 GCC toolchains link). The F686 repair
/// clears SHF_WRITE from `.text` only for input sections: the linker's own
/// (here empty) `.got`/`.got.plt` hosted by the `*(.got .got.*)` statement
/// still OR their write flag in, so bald's `.text` is `WAX` and the code
/// LOAD `RWE` — W^X lost, with no RWX warning. The same happens with any
/// script that puts `*(.got)` in `.text`, on x86-64, i386 (`-m elf_i386`,
/// even non-PIE), RISC-V and AArch64 `-pie`.
/// Likely crate: bald-layout-assign-sections (the `.text` SHF_WRITE rule runs
/// before synthetic GOT hosts contribute their flags).
#[test]
fn text_collecting_linker_got_stays_read_only() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler unavailable");
        return;
    }
    let mut t = TestDir::new();
    let entry = t.compile(
        "Entry.s",
        ".section .text._ModuleEntryPoint,\"ax\",@progbits\n.globl _ModuleEntryPoint\n_ModuleEntryPoint:\n\
         \tleaq gEfiCallerIdGuid(%rip), %rax\n\tmovl Revision(%rip), %eax\n\tret\n\
         .section .data.gEfiCallerIdGuid,\"aw\",@progbits\n.globl gEfiCallerIdGuid\n\
         gEfiCallerIdGuid: .long 1, 2, 3, 4\n\
         .section .data.Revision,\"aw\",@progbits\n.globl Revision\nRevision: .long 7\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    std::fs::write(t.path("GccBase.lds"), EDK2_GCC_BASE_LDS).unwrap();
    let args = [
        "-m",
        "elf_x86_64",
        "-pie",
        "-q",
        "--gc-sections",
        "-z",
        "common-page-size=0x40",
        "--entry",
        "_ModuleEntryPoint",
        "-u",
        "_ModuleEntryPoint",
        "--defsym=PECOFF_HEADER_SIZE=0x228",
        "--script=GccBase.lds",
        entry.to_str().unwrap(),
    ];
    let reference = "/opt/bald-test/binutils-2.44/bin/ld";
    if Path::new(reference).exists() {
        let output = Command::new(reference)
            .current_dir(t.dir.path())
            .args(args)
            .args(["-o", "Module.ref.dll"])
            .output()
            .expect("run GNU ld");
        assert!(output.status.success(), "GNU ld refused:\n{}", String::from_utf8_lossy(&output.stderr));
        let image = t.path("Module.ref.dll");
        assert_eq!(section_flags(&image, ".text"), "AX", "GNU ld's .text");
        assert_eq!(load_flags(&image, 0x1000), "RE", "GNU ld's code LOAD");
    }
    let output = bald(&t, &[&args[..], &["-o", "Module.dll"]].concat());
    assert!(output.status.success(), "bald failed:\n{}", String::from_utf8_lossy(&output.stderr));
    let image = t.path("Module.dll");
    assert_eq!(
        (section_flags(&image, ".text"), load_flags(&image, 0x1000)),
        ("AX".to_owned(), "RE".to_owned()),
        "bald makes .text writable (and its code LOAD RWX) because the linker's .got is hosted there"
    );
}
