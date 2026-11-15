#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use std::path::Path;
use std::process::Command;

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// Verify the effective page mapping, including the last LOAD's permissions.
/// Disjoint section/file ranges alone miss a later mmap erasing earlier bytes.
fn check_load_pages(image: &Path) {
    let bytes = std::fs::read(image).unwrap();
    assert_eq!(&bytes[..7], b"\x7fELF\x02\x01\x01");
    let offset = word(&bytes, 32) as usize;
    let count = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let mut loads = Vec::new();
    for i in 0..count {
        let at = offset + i * 56;
        if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 1 {
            continue;
        }
        let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        let (file, address, size, memory, align) = (
            word(&bytes, at + 8),
            word(&bytes, at + 16),
            word(&bytes, at + 32),
            word(&bytes, at + 40),
            word(&bytes, at + 48),
        );
        assert!(size <= memory && file + size <= bytes.len() as u64);
        if align > 1 {
            assert_eq!(file % align, address % align);
        }
        if size != 0 {
            let start = address / 4096;
            let end = (address + size - 1) / 4096;
            for &(previous_start, previous_end, previous_delta, previous_flags) in &loads {
                if start <= previous_end && previous_start <= end {
                    assert_eq!((file / 4096).wrapping_sub(start), previous_delta, "LOAD remaps earlier bytes");
                    assert_eq!(flags & previous_flags, previous_flags, "LOAD removes earlier permissions");
                }
            }
            loads.push((start, end, (file / 4096).wrapping_sub(start), flags));
        }
    }
}

fn source() -> &'static str {
    ".text\n.globl _start\n_start:\n\
     movl $0x11223344, normal(%rip)\nmovl $0x55667788, back(%rip)\n\
     cmpl $0x11223344, normal(%rip)\njne bad\ncmpl $0x55667788, back(%rip)\njne bad\n\
     call check\nmov $42,%edi\njmp done\nbad: mov $1,%edi\n\
     done: mov $60,%eax\nsyscall\ncheck: ret\n\
     .section .rodata,\"a\"\n.byte 1\n\
     .data\nnormal: .long 0\n\
     .section .data2,\"aw\"\nback: .long 0\n.fill 60,1,3\n\
     .section .note.GNU-stack,\"\",@progbits\n"
}

fn script(text: &str, back: &str) -> String {
    format!(
        "SECTIONS {{ . = {text}; .text : {{ *(.text) }}\n\
         .rodata : {{ *(.rodata) }} .data : {{ *(.data) }}\n\
         .data2 {back} : {{ *(.data2) }} }}\n"
    )
}

fn link(t: &TestDir, linker: &Path, args: &[&str]) {
    output_ok(
        Command::new(linker)
            .current_dir(t.dir.path())
            .env("BALD_CACHE", "0")
            .args(args)
            .args(["-T", "t.ld", "-e", "_start", "-o", "out"])
            .args(&t.objects),
        "backwards script LOADs",
    );
    check_load_pages(&t.path("out"));
}

/// LLD 23 underflows file offsets for these backwards VMA families. A
/// bounded ELF must also map every shared page consistently; accepting the
/// script with disjoint file ranges is insufficient.
#[test]
fn backwards_script_outputs_have_consistent_file_pages_and_permissions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", source(), &[]);
    for (seed, text, back) in [
        (550204, "0x1000 + SIZEOF_HEADERS", "3"),
        (550205, "0x200000", "ALIGN(2260, 8)"),
        (550209, "0x200000", "ALIGN(0x1000, 32)"),
        (550218, "SIZEOF_HEADERS + 0x30", "4"),
        (550256, "0x1000 + SIZEOF_HEADERS", "0"),
        (550261, "0x400000", "0x100"),
    ] {
        std::fs::write(t.path("t.ld"), script(text, back)).unwrap();
        link(&t, &bald_executable(), &["--no-fork", "--personality=lld"]);
        assert!(std::fs::metadata(t.path("out")).unwrap().len() < 0x10000, "seed {seed}");
    }
}

/// All four sections occupy one page. Both writable regions must survive
/// the map, and the code must remain executable after writing to them.
#[test]
fn backwards_same_page_code_and_data_run_after_both_data_regions_are_written() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", source(), &[]);
    std::fs::write(t.path("t.ld"), script("0x400200", "0x400004")).unwrap();
    let gnu = std::env::var_os("BALD_REFERENCE_GNU_LD").unwrap_or_else(|| "ld.bfd".into());
    if Command::new(&gnu).arg("--version").output().is_ok_and(|out| out.status.success()) {
        link(&t, Path::new(&gnu), &[]);
        assert_eq!(Command::new(t.path("out")).status().unwrap().code(), Some(42));
    }
    link(&t, &bald_executable(), &["--no-fork", "--personality=lld"]);
    assert_eq!(Command::new(t.path("out")).status().unwrap().code(), Some(42));
}

#[test]
fn a_backwards_group_inside_an_earlier_loads_gap_keeps_the_later_member_in_the_file() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".section .a,\"ax\"\n.globl _start\n_start: call at_c\nmov $60,%eax\nsyscall\n\
        .section .c,\"ax\"\nat_c: mov $42,%edi\nret\n\
        .section .b,\"aw\"\n.byte 42\n.section .d,\"ax\"\nret\n.section .e,\"aw\"\n.byte 43\n",
        &[],
    );
    std::fs::write(
        t.path("t.ld"),
        "SECTIONS { .a 0x401000 : { *(.a) }\n\
        .c 0x403000 : { *(.c) } .b 0x402000 : { *(.b) }\n\
        .d 0x405000 : { *(.d) } .e 0x404000 : { *(.e) } }\n",
    )
    .unwrap();
    link(&t, &bald_executable(), &["--no-fork", "--personality=lld"]);
    assert_eq!(Command::new(t.path("out")).status().unwrap().code(), Some(42));
}

#[test]
fn a_sparse_backwards_data_page_preserves_the_headers_mapped_in_its_prefix() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs x86-64 Linux assembler");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl _start\n_start: movl $42,state(%rip)\n\
        mov state(%rip),%edi\nmov $60,%eax\nsyscall\n.data\nstate: .long 0\n\
        .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    std::fs::write(
        t.path("t.ld"),
        "SECTIONS { .text 0x500100 : { *(.text) }\n\
        .data 0x4008d8 : { *(.data) } }\n",
    )
    .unwrap();
    link(&t, &bald_executable(), &["--no-fork", "--personality=lld"]);
    assert_eq!(Command::new(t.path("out")).status().unwrap().code(), Some(42));
}
