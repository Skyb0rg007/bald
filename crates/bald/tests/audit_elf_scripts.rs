#![cfg(target_os = "linux")]
//! Linker-script layouts (round 2) where bald's output differs from GNU ld in
//! ways that break or weaken the linked program.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use std::path::Path;
use std::process::Command;

fn link(t: &TestDir, script: &str, object: &Path, args: &[&str]) -> std::path::PathBuf {
    let script_path = t.path("script.ld");
    std::fs::write(&script_path, script).unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(args)
            .arg("-T")
            .arg(&script_path)
            .arg(object)
            .arg("-o")
            .arg(&image),
        "bald",
    );
    image
}

/// The flags column of every PT_LOAD in `image`.
fn load_flags(image: &Path) -> Vec<String> {
    readelf_stdout(&["-lW"], image)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // LOAD offset vaddr paddr filesz memsz flags... align
            fields[6..fields.len() - 1].concat()
        })
        .collect()
}

/// A `-T` script whose only commands are symbol assignments and an `INSERT`
/// augments GNU ld's default layout, as any INSERT script does (ld's
/// `lang_add_insert` restores the default script): the assignments are
/// spliced in after the named section and every section keeps its default
/// address. bald dropped the INSERT when the script had no `SECTIONS`
/// command and laid the image out as a SECTIONS-less `-T` script, at address
/// 0 in one RWE segment, so the x86-64 executable cannot even be loaded.
#[test]
fn insert_without_sections_keeps_the_default_layout() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "start.s",
        ".text\n.globl _start\n_start: movq $my_const, %rdi\n mov $60, %eax\n syscall\n\
         .data\n.quad my_const\n",
        &[],
    );
    let image = link(&t, "my_const = 42;\nINSERT AFTER .text;\n", &object, &["-static"]);
    let start = sym_addr(&image, "_start");
    assert_eq!(start, 0x401000, "the default layout puts .text at 0x401000:\n{}", readelf_stdout(&["-lW"], &image));
    assert!(
        !load_flags(&image).iter().any(|flags| flags == "RWE"),
        "the default layout has no RWE segment:\n{}",
        readelf_stdout(&["-lW"], &image)
    );
    let status = Command::new(&image).status().unwrap();
    assert_eq!(status.code(), Some(42));
}

/// GNU ld evaluates the commands an INSERT splices into its default script
/// where they land: `INSERT BEFORE .init_array` puts them after the
/// script's `DATA_SEGMENT_ALIGN`, so a leading assignment (`. = ALIGN(16);`,
/// `mark = .;`) and the writable section after it start in the data segment,
/// whether or not the link has an `.init_array`. When the inserted commands
/// began with an assignment, bald evaluated `.` at the end of the last
/// section before the anchor (here `.text`), placing the writable section on
/// the code page: the code segment became RWE (silently W^X-violating) and
/// `mark` held a code address. An address expression on the inserted
/// description (`.mytab ALIGN(64) :`, `INSERT AFTER .data.rel.ro`) was
/// evaluated at that same cursor, putting the writable section on the
/// read-only data page and making `.rodata` writable.
#[test]
fn insert_with_leading_assignment_stays_in_the_data_segment() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "table.s",
        ".text\n.globl _start\n_start: lea __tab_start(%rip), %rax\n lea __tab_end(%rip), %rbx\n\
         mov (%rax), %edi\n mov $60, %eax\n syscall\n\
         .section .mytab,\"aw\"\n.long 9\n.data\n.long 1\n",
        &[],
    );
    let image = link(
        &t,
        "SECTIONS { mark = .; .mytab : { __tab_start = .; KEEP(*(.mytab)) __tab_end = .; } }\n\
         INSERT BEFORE .init_array;\n",
        &object,
        &["-static"],
    );
    let headers = readelf_stdout(&["-lW"], &image);
    assert!(!load_flags(&image).iter().any(|flags| flags.contains('W') && flags.contains('E')), "{headers}");
    let next_page = (sym_addr(&image, "_start") + 0x1000) & !0xfff;
    let mark = sym_addr(&image, "mark");
    assert!(mark >= next_page, "mark {mark:#x} must lie past the code page:\n{headers}");
    assert_eq!(mark, sym_addr(&image, "__tab_start"), "{headers}");
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(9));

    let object = t.obj(
        "rodata.s",
        ".text\n.globl _start\n_start: lea __tab_start(%rip), %rax\n mov (%rax), %edi\n mov $60, %eax\n syscall\n\
         .section .mytab,\"aw\"\n.long 9\n.section .rodata,\"a\"\n.long 3\n.data\n.long 1\n",
        &[],
    );
    let image = link(
        &t,
        "SECTIONS { .mytab ALIGN(64) : { __tab_start = .; KEEP(*(.mytab)) } } INSERT AFTER .data.rel.ro;\n",
        &object,
        &["-static"],
    );
    let headers = readelf_stdout(&["-lW"], &image);
    let rodata = segments_of(&image, ".rodata");
    assert!(!rodata.is_empty(), "{headers}");
    assert!(rodata.iter().all(|flags| !flags.contains('W')), ".rodata must stay read-only:\n{headers}");
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(9));
}

/// The flags of every PT_LOAD that holds `section`.
fn segments_of(image: &Path, section: &str) -> Vec<String> {
    let text = readelf_stdout(&["-lW"], image);
    let headers: Vec<(bool, String)> = text
        .lines()
        .map(str::trim_start)
        .skip_while(|line| !line.starts_with("Type"))
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter(|line| !line.starts_with('['))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields[0] == "LOAD", fields[6..fields.len() - 1].concat())
        })
        .collect();
    let mapping = text.lines().skip_while(|line| !line.contains("Segment Sections")).skip(1);
    mapping
        .zip(headers)
        .filter(|(line, (load, _))| *load && line.split_whitespace().skip(1).any(|name| name == section))
        .map(|(_, (_, flags))| flags)
        .collect()
}

/// An output section with no address takes GNU ld's "next free address" of
/// its region (the default one here), which only allocated sections
/// advance: non-allocated sections pinned at 0 (`.stab 0`, `.comment 0`,
/// the DWARF sections of ld's default script) leave it alone. So a loadable
/// section appended after the debug sections of a copied default script
/// lands right after the image's last allocated section. When an empty
/// `.stab 0` preceded a non-empty `.comment 0`, bald placed the appended
/// section at address 0 instead: a PT_LOAD at virtual address 0 (which
/// `vm.mmap_min_addr` normally forbids), the spurious "PHDR segment not
/// covered by LOAD segment" error once an executable has program headers,
/// or (a `.dynamic` moved to the end of `ld -shared --verbose`'s script) a
/// shared library whose first LOAD no longer maps its ELF header, which
/// ld.so rejects with "object file has no dynamic section".
#[test]
fn section_after_pinned_nonalloc_sections_continues_the_image() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "tail.s",
        ".text\n.globl _start\n_start: mov myval(%rip), %edi\n mov $60, %eax\n syscall\n\
         .section .myro,\"a\"\nmyval: .long 7\n\
         .section .comment,\"MS\",@progbits,1\n.asciz \"hello\"\n",
        &[],
    );
    let image = link(
        &t,
        "SECTIONS {\n  . = 0x400000 + SIZEOF_HEADERS;\n  .text : { *(.text) }\n\
         .stab 0 : { *(.stab) }\n  .comment 0 : { *(.comment) }\n  .myro : { *(.myro) }\n}\n",
        &object,
        &["-static"],
    );
    let myval = sym_addr(&image, "myval");
    assert!(
        myval > sym_addr(&image, "_start"),
        ".myro must follow .text, not sit at {myval:#x}:\n{}",
        readelf_stdout(&["-lSW"], &image)
    );
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(7));
}

/// lld's `OVERWRITE_SECTIONS` keeps the built-in layout (no `SECTIONS`
/// command), so inputs it does not describe still take their default output
/// names: `.init_array.NNNNN` joins `.init_array` (sorted by priority) and
/// `.text.hot` joins `.text`, exactly as without the script. Run as
/// `ld.lld`, bald kept every undescribed input under its own name once the
/// script had an `OVERWRITE_SECTIONS` command, so a priority constructor's
/// `.init_array.00200` became a separate output section past
/// `__init_array_end` (and `DT_INIT_ARRAYSZ`): the constructor never ran.
#[test]
fn lld_overwrite_sections_keeps_default_output_names() {
    if !elf_x86_64_host() {
        eprintln!("skipping: no x86-64 ELF host");
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "ctors.s",
        ".text\n.globl _start\n_start: lea __init_array_start(%rip), %rax\n\
         lea __init_array_end(%rip), %rdi\n sub %rax, %rdi\n mov $60, %eax\n syscall\n\
         .section .init_array.00200,\"aw\",@init_array\n.quad 0x1111\n\
         .section .init_array,\"aw\",@init_array\n.quad 0x2222\n",
        &[],
    );
    let ld_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
    let script = t.path("overwrite.ld");
    std::fs::write(&script, "OVERWRITE_SECTIONS { .data : { *(.data) } }\n").unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(&ld_lld)
            .env("BALD_CACHE", "0")
            .arg("-static")
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "bald as ld.lld",
    );
    let sections = readelf_stdout(&["-SW"], &image);
    assert!(!sections.contains(".init_array.00200"), "{sections}");
    // The exit status is __init_array_end - __init_array_start: both entries.
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(16), "{sections}");
}
