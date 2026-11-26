use crate::absolute_symbol_relocations::bald;
use crate::lld_link_fixture::ARCHES;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::available;

/// LLD-style layouts may merge zero fill into `.data`'s virtual tail.
#[test]
fn subpage_alignment_keeps_raw_file_offsets_equal_to_rvas() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for arch in ARCHES {
        let prefix = arch.prefix();
        let object = f.cc(
            &format!("low-{}", arch.name()),
            &format!(
                ".text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n{} {prefix}entry\n.bss\n.space 0x2000\n",
                arch.word()
            ),
            arch,
        );
        let image = bald(&f, "low", &[&object], &["/align:512", "/filealign:512"]);
        for section in image.sections.iter().filter(|s| s.raw != 0) {
            assert_eq!(section.offset, section.rva, "{arch:?} {}", String::from_utf8_lossy(&section.name));
        }
        let reloc = image.find(b".reloc").unwrap().rva as usize;
        let start = match image.find(b".bss") {
            Some(bss) => bss.rva as usize,
            None => image.find(b".data").unwrap().rva as usize + arch.width(),
        };
        assert!(image.data[start..reloc].iter().all(|&b| b == 0), "{arch:?}");
    }
}
