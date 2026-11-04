#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Neighbor coverage for GNU script ownership and empty input descriptions.
use bald_test_support_base::elf_core::TestDir;
use std::path::Path;
use std::process::{Command, Output};
fn run(command: &mut Command) -> Output {
    let result = command.output().expect("run tool");
    assert!(result.status.success(), "{command:?}: {}", String::from_utf8_lossy(&result.stderr));
    result
}
fn ld(dir: &TestDir) -> std::path::PathBuf {
    let path = dir.path("ld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &path).unwrap();
    path
}
fn contiguous_relocations(image: &Path, plt_alignment: u64) {
    let output = run(Command::new("readelf").args(["-SW"]).arg(image));
    let sections = String::from_utf8_lossy(&output.stdout);
    let mut general = Vec::new();
    let mut plt = Vec::new();
    for line in sections.lines() {
        let Some((_, rest)) = line.trim_start().strip_prefix('[').and_then(|s| s.split_once(']')) else { continue };
        let fields: Vec<_> = rest.split_whitespace().collect();
        if fields.len() < 6 || fields[1] != "RELA" {
            continue;
        }
        let address = u64::from_str_radix(fields[2], 16).unwrap();
        let size = u64::from_str_radix(fields[4], 16).unwrap();
        if size == 0 {
            continue;
        }
        if matches!(fields[0], ".rela.plt" | ".rela.iplt") {
            plt.push((address, size));
        } else {
            general.push((address, size));
        }
    }
    general.sort_unstable();
    let output = run(Command::new("readelf").args(["-dW"]).arg(image));
    let dynamic = String::from_utf8_lossy(&output.stdout);
    let value = |tag: &str| {
        let line = dynamic.lines().find(|line| line.contains(tag)).unwrap();
        let value = line.split_once(tag).unwrap().1.split_whitespace().next().unwrap();
        if let Some(hex) = value.strip_prefix("0x") {
            u64::from_str_radix(hex, 16).unwrap()
        } else {
            value.parse().unwrap()
        }
    };
    let start = value("(RELA)");
    let end = start + value("(RELASZ)");
    let mut cursor = start;
    for (address, size) in general {
        assert_eq!(address, cursor, "non-PLT relocation gap: {sections}");
        cursor += size;
    }
    assert_eq!(cursor, end, "DT_RELA/DT_RELASZ must span exactly the complete general run");
    assert!(plt.iter().all(|&(address, _)| address % plt_alignment == 0), "PLT relocation alignment: {sections}");
    assert!(
        plt.iter().all(|&(address, size)| address >= end || address + size <= start),
        "DT_JMPREL records must not overlap the general relocation run: {sections}"
    );
}
const SCRIPT: &str = r#"SECTIONS
{
  PROVIDE (__executable_start = SEGMENT_START("text-segment", 0x400000));
  . = SEGMENT_START("text-segment", 0x400000) + SIZEOF_HEADERS;
  .interp         : { *(.interp) }
  .hash           : { *(.hash) }
  .gnu.hash       : { *(.gnu.hash) }
  .dynsym         : { *(.dynsym) }
  .dynstr         : { *(.dynstr) }
  .gnu.version    : { *(.gnu.version) }
  .gnu.version_r  : { *(.gnu.version_r) }
  .rela.init      : { *(.rela.init) }
  .rela.text      : { *(.rela.text .rela.text.* .rela.gnu.linkonce.t.*) }
  .rela.fini      : { *(.rela.fini) }
  .rela.rodata    : { *(.rela.rodata .rela.rodata.* .rela.gnu.linkonce.r.*) }
  .rela.data.rel.ro   : { *(.rela.data.rel.ro .rela.data.rel.ro.* .rela.gnu.linkonce.d.rel.ro.*) }
  .rela.data      : { *(.rela.data .rela.data.* .rela.gnu.linkonce.d.*) }
  .rela.tdata	  : { *(.rela.tdata .rela.tdata.* .rela.gnu.linkonce.td.*) }
  .rela.tbss	  : { *(.rela.tbss .rela.tbss.* .rela.gnu.linkonce.tb.*) }
  .rela.ctors     : { *(.rela.ctors) }
  .rela.dtors     : { *(.rela.dtors) }
  .rela.got       : { *(.rela.got) }
  .rela.bss       : { *(.rela.bss .rela.bss.* .rela.gnu.linkonce.b.*) }
  .rela.ifunc     : { *(.rela.ifunc) }
  .rela.plt       :
    {
      *(.rela.plt)
      PROVIDE_HIDDEN (__rela_iplt_start = .);
      *(.rela.iplt)
      PROVIDE_HIDDEN (__rela_iplt_end = .);
    }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .init           : { KEEP (*(SORT_NONE(.init))) }
  .plt            : { *(.plt) *(.iplt) }
  .plt.got        : { *(.plt.got) }
  .plt.sec        : { *(.plt.sec) }
  .text           : { *(.text .stub .text.* .gnu.linkonce.t.*) }
  .fini           : { KEEP (*(SORT_NONE(.fini))) }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .rodata         : { *(.rodata .rodata.* .gnu.linkonce.r.*) }
  .eh_frame_hdr   : { *(.eh_frame_hdr) }
  .eh_frame       : ONLY_IF_RO { KEEP (*(.eh_frame)) }
  . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));
  .init_array     : { KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP (*(.init_array)) }
  .fini_array     : { KEEP (*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP (*(.fini_array)) }
  .data.rel.ro    : { *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }
  .dynamic        : { *(.dynamic) }
  .got            : { *(.got) *(.igot) }
  . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);
  .got.plt        : { *(.got.plt) *(.igot.plt) }
  .data           : { *(.data .data.* .gnu.linkonce.d.*) }
  _edata = .; PROVIDE (edata = .);
  __bss_start = .;
  .bss            : { *(.dynbss) *(.bss .bss.* .gnu.linkonce.b.*) *(COMMON) }
  _end = .; PROVIDE (end = .);
  . = DATA_SEGMENT_END (.);
  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
"#;
#[test]
fn nocombreloc_scripts_keep_pic_pie_and_copy_records_contiguous() {
    for (name, compile, mode) in [
        ("pic", "-fPIC", "-no-pie"),
        ("pie", "-fPIE", "-pie"),
        ("pie_aligned", "-fPIE", "-pie"),
        ("copy", "-fno-pic", "-no-pie"),
    ] {
        let dir = TestDir::new();
        let linker = ld(&dir);
        let script = if name == "pie_aligned" {
            SCRIPT.replace("  .rela.plt       :", "  . = ALIGN(0x100);\n  .rela.plt       :")
        } else {
            SCRIPT.to_owned()
        };
        std::fs::write(dir.path("script.ld"), script).unwrap();
        std::fs::write(dir.path("input.c"), "#include <stdio.h>\nstatic int ready; __attribute__((constructor)) static void init(void){ready=7;} int (*say)(const char *)=puts; int main(void){if(ready!=7)return 2;say(\"pointer\");fprintf(stdout,\"stdio\\n\");return 0;}\n").unwrap();
        run(Command::new("gcc").current_dir(dir.path("")).args(["-O1", compile, "-c", "input.c", "-o", "input.o"]));
        for threads in ["1", "4"] {
            run(Command::new("gcc")
                .current_dir(dir.path(""))
                .arg(format!("-B{}/", linker.parent().unwrap().display()))
                .args([mode, "-Wl,-z,nocombreloc", "-Wl,-T,script.ld", "input.o", "-o", "image"])
                .arg(format!("-Wl,--threads={threads}"))
                .env("BALD_CACHE", "0"));
            let output = run(&mut Command::new(dir.path("image")));
            assert_eq!(output.stdout, b"pointer\nstdio\n", "{name}/{threads}");
            contiguous_relocations(&dir.path("image"), if name == "pie_aligned" { 0x100 } else { 1 });
            let relocs = run(Command::new("readelf").args(["-rW"]).arg(dir.path("image")));
            let relocs = String::from_utf8_lossy(&relocs.stdout);
            assert!(relocs.contains("Relocation section '.rela.got'"), "{name}: {relocs}");
            if name == "copy" {
                assert!(relocs.contains("Relocation section '.rela.bss'"), "{relocs}");
            }
            assert!(!relocs.contains("Relocation section '.rela.dyn'"), "{name}: {relocs}");
        }
    }
}
#[test]
fn script_note_type_uses_empty_inputs_and_preserves_discard() {
    for (first, discard, expected) in [(true, false, "PROGBITS"), (false, false, "NOTE"), (true, true, "NOTE")] {
        let dir = TestDir::new();
        let linker = ld(&dir);
        std::fs::write(dir.path("empty.s"), ".section .note.GNU-stack,\"\",@progbits\n").unwrap();
        std::fs::write(dir.path("note.s"),".section .note.version,\"a\",@note\n.balign 4\n.long 4,4,1\n.asciz \"PRJ\"\n.long 42\n.text\n.globl _start\n_start: ret\n").unwrap();
        for name in ["empty", "note"] {
            run(Command::new("gcc").current_dir(dir.path("")).args([
                "-c",
                &format!("{name}.s"),
                "-o",
                &format!("{name}.o"),
            ]));
        }
        let remove = if discard { "/DISCARD/ : { *(.note.GNU-stack) }" } else { "" };
        std::fs::write(
            dir.path("script.ld"),
            format!("SECTIONS {{ . = 0x400000; {remove} .notes : {{ *(.note.*) }} .text : {{ *(.text) }} }}"),
        )
        .unwrap();
        for threads in ["1", "4"] {
            let objects = if first { ["empty.o", "note.o"] } else { ["note.o", "empty.o"] };
            run(Command::new(&linker)
                .current_dir(dir.path(""))
                .arg(format!("--threads={threads}"))
                .args(["-T", "script.ld", objects[0], objects[1], "-o", "image"])
                .env("BALD_CACHE", "0"));
            let output = run(Command::new("readelf").args(["-SW"]).arg(dir.path("image")));
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(text.lines().find(|l| l.contains(" .notes ")).unwrap().contains(expected), "{text}");
        }
    }
}
#[test]
fn replacing_script_provided_array_bounds_remain_defined() {
    let dir = TestDir::new();
    let linker = ld(&dir);
    std::fs::write(
        dir.path("input.s"),
        ".globl _start\n.text\n_start: ret\n.section .init_array,\"aw\",@init_array\n.quad _start\n",
    )
    .unwrap();
    run(Command::new("gcc").current_dir(dir.path("")).args(["-c", "input.s", "-o", "input.o"]));
    std::fs::write(dir.path("script.ld"),"SECTIONS { . = 0x400000; .text : { *(.text) } .init_array : { __init_array_start = .; *(.init_array) __init_array_end = .; } }").unwrap();
    run(Command::new(&linker).current_dir(dir.path("")).args(["-T", "script.ld", "input.o", "-o", "image"]));
    let output = run(Command::new("nm").arg(dir.path("image")));
    let symbols = String::from_utf8_lossy(&output.stdout);
    for name in ["__init_array_start", "__init_array_end"] {
        assert!(symbols.lines().any(|l| l.ends_with(name)), "{symbols}");
    }
    assert!(Path::new(&linker).exists());
}
