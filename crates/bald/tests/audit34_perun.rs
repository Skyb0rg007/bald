//! Round-34 audit (round 10, strict criteria) of PE/COFF programs that run
//! differently: MinGW and lld-link style C/C++ programs and DLLs linked by
//! bald and by LLD 23 / GNU ld (MinGW binutils 2.41.90), run under wine.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn has(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn checked(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{:?}: {}", command, String::from_utf8_lossy(&output.stderr));
}

/// `(name, VirtualAddress, SizeOfRawData, PointerToRawData)` of each section header.
fn section_headers(image: &[u8]) -> Vec<(String, u32, u32, u32)> {
    let u16_at = |o: usize| u16::from_le_bytes([image[o], image[o + 1]]) as usize;
    let u32_at = |o: usize| u32::from_le_bytes(image[o..o + 4].try_into().unwrap());
    let pe = u32_at(0x3c) as usize;
    let count = u16_at(pe + 6);
    let first = pe + 24 + u16_at(pe + 20);
    (0..count)
        .map(|i| {
            let o = first + 40 * i;
            let name = String::from_utf8_lossy(&image[o..o + 8]).trim_end_matches('\0').to_owned();
            (name, u32_at(o + 12), u32_at(o + 16), u32_at(o + 20))
        })
        .collect()
}

/// Severity: loader refuses the image (category C, Windows/wine PE loader).
///
/// With a section alignment below the page size, the Windows loader maps
/// the file flat, so it requires FileAlignment == SectionAlignment and every
/// section's PointerToRawData to equal its VirtualAddress (wine's
/// `map_image_into_view`: "Windows refuses to load in that case too"; ReactOS
/// `PeFmtCreateSection` has the same rule). bald's GNU personality
/// deliberately keeps file offsets equal to RVAs in this mode
/// (bald-pe-image-layout `layout.rs`: "Preserve direct mapping for compatible
/// sub-page alignments"), but an uninitialized section (`.bss`, raw size 0)
/// gets PointerToRawData 0 (layout.rs sets `file_off = 0`, and
/// bald-pe-write-headers encodes 0 for every raw-size-0 section), so wine
/// refuses the whole image ("Bad EXE format"). Setting the `.bss` header's
/// PointerToRawData to its RVA in the same file makes it load and exit 42.
/// (GNU ld 2.41.90 and LLD 23 also produce unloadable images here, because
/// their file offsets fall behind the RVAs after `.bss`; bald's ld.lld and
/// lld-link personalities merge `.bss` into `.data` and their images load.)
/// Repro: `ld -m i386pep --section-alignment 0x200 --file-alignment 0x200`
/// of a program with a `.bss` array before `.idata`.
#[test]
fn gnu_pe_sub_page_alignment_bss_header_keeps_flat_mapping() {
    if !has("x86_64-w64-mingw32-as") || !has("x86_64-w64-mingw32-dlltool") || !has("wine") {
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
    let ld = dir.join("ld");
    std::os::unix::fs::symlink(bald_executable(), &ld).unwrap();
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
    let image = std::fs::read(dir.join("a.exe")).unwrap();
    let headers = section_headers(&image);
    assert!(headers.iter().any(|(name, ..)| name == ".bss"), "{headers:?}");
    let status = Command::new("wine").current_dir(dir).arg("a.exe").env("WINEDEBUG", "-all").output().unwrap().status;
    let mismatched: Vec<_> = headers.iter().filter(|(_, rva, _, raw)| rva != raw).collect();
    assert!(
        mismatched.is_empty() && status.code() == Some(42),
        "flat-mapped image needs PointerToRawData == VirtualAddress for every section; mismatched {mismatched:?}; \
         wine exit {:?} (expected 42)",
        status.code()
    );
}
