#![cfg(target_os = "linux")]

use crate::lld_link_fixture::Image;
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_tools::available;
use std::path::Path;
use std::process::Command;

fn checked(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{:?}: {}", command, String::from_utf8_lossy(&output.stderr));
}

/// `(name, VirtualAddress, SizeOfRawData, PointerToRawData)` of each section header.
fn section_headers(image: &Path) -> Vec<(String, u32, u32, u32)> {
    let sections = Image::read(image).sections.into_iter();
    sections.map(|s| (String::from_utf8_lossy(&s.name).into_owned(), s.rva, s.raw, s.offset)).collect()
}

/// With a section alignment below the page size, the Windows loader maps the
/// file flat, so it requires FileAlignment == SectionAlignment and every
/// section's PointerToRawData to equal its VirtualAddress (wine's
/// `map_image_into_view`: "Windows refuses to load in that case too"; ReactOS
/// `PeFmtCreateSection` has the same rule).
#[test]
fn gnu_pe_sub_page_alignment_bss_header_keeps_flat_mapping() {
    if !available("x86_64-w64-mingw32-as") || !available("x86_64-w64-mingw32-dlltool") || !available("wine") {
        eprintln!("skipping: MinGW binutils or wine not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::write(
        dir.join("a.s"),
        ".text\n.globl start\nstart:\n  subq $40, %rsp\n  movl $42, counter+1020(%rip)\n\
         \x20 movl counter+1020(%rip), %ecx\n  addl counter(%rip), %ecx\n  call *__imp_ExitProcess(%rip)\n\
         .data\n.globl initialized\ninitialized:\n  .long 1\n\
         .bss\n.globl counter\ncounter:\n  .space 1024\n",
    )
    .unwrap();
    std::fs::write(dir.join("k.def"), "LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n").unwrap();
    checked(Command::new("x86_64-w64-mingw32-as").current_dir(dir).args(["a.s", "-o", "a.o"]));
    checked(Command::new("x86_64-w64-mingw32-dlltool").current_dir(dir).args(["-d", "k.def", "-l", "libk.a"]));
    let ld = bald_as(dir, "ld");
    checked(Command::new(&ld).current_dir(dir).args([
        "-m",
        "i386pep",
        "--section-alignment",
        "0x200",
        "--file-alignment",
        "0x200",
        "-e",
        "start",
        "a.o",
        "libk.a",
        "-o",
        "a.exe",
    ]));
    let headers = section_headers(&dir.join("a.exe"));
    assert!(headers.iter().any(|(name, ..)| name == ".bss"), "{headers:?}");
    // Wine 9.0 aborts at start-up when TMPDIR is set.
    let status = Command::new("wine")
        .current_dir(dir)
        .arg("a.exe")
        .env("WINEDEBUG", "-all")
        .env_remove("TMPDIR")
        .output()
        .unwrap()
        .status;
    let mismatched: Vec<_> = headers.iter().filter(|(_, rva, _, raw)| rva != raw).collect();
    assert!(
        mismatched.is_empty() && status.code() == Some(42),
        "flat-mapped image needs PointerToRawData == VirtualAddress for every section; mismatched {mismatched:?}; \
         wine exit {:?} (expected 42)",
        status.code()
    );
}
