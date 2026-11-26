//! i386 `.eh_frame_hdr` search tables at text addresses either side of the
//! signed 32-bit boundary, from GNU ld 2.44, LLD and both bald personalities.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;

/// Signed data-relative table words represent unsigned target addresses.
#[test]
fn elf32_search_table_words_wrap_to_unsigned_addresses() {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = AsmLinks::new();
    let source: String = [2, 0, 1]
        .iter()
        .map(|i| format!(".section .text.f{i},\"ax\",@progbits\n.globl f{i}\n.type f{i},@function\nf{i}:\n.cfi_startproc\nnop\nret\n.cfi_endproc\n"))
        .collect();
    let object = t.obj_for("unwind", "x86_64-linux-gnu", &["-m32"], &source);
    for base in [0x41_0000u64, 0x7fff_0000, 0xffff_0000] {
        let text = format!("-Ttext={base:#x}");
        for (n, linker) in t.gnu_lld_and_bald().iter().enumerate() {
            let output = format!("unwind{n}");
            t.checked(linker, &output, &["-m", "elf_i386", "--eh-frame-hdr", &text, "-e", "f0", &object]);
            let image = Image::read(&t.path(&output));
            let case = format!("{} {text}", linker.display());
            let header = image.expect(".eh_frame_hdr");
            let data = image.contents(header);
            assert_eq!(data[..4], [1, 0x1b, 3, 0x3b], "{case}");
            let word = |at: usize| i32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            assert_eq!(word(8), 3, "{case}");
            let address = |offset: i32| (header.addr as u32).wrapping_add(offset as u32) as u64;
            let pcs: Vec<u64> = (0..3).map(|i| address(word(12 + 8 * i))).collect();
            let mut functions: Vec<u64> = (0..3).map(|i| image.symbol(&format!("f{i}"))).collect();
            functions.sort_unstable();
            assert_eq!(pcs, functions, "{case}");
            let frame = image.expect(".eh_frame");
            for i in 0..3 {
                let fde = address(word(16 + 8 * i));
                assert!((frame.addr..frame.addr + frame.size).contains(&fde), "{case}");
            }
        }
    }
}
