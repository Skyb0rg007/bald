use super::{Image, Tls};
use bald_elf_replace_elf::{Rela, SECTION_SIZE, STV_HIDDEN, SYMBOL_SIZE, Section, Symbol};
use bald_elf_replace_notes::{merges_into, properties};
use bald_elf_types::{
    R_X86_64_IRELATIVE, SHF_ALLOC, SHN_XINDEX, SHT_DYNSYM, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
    STB_GLOBAL, STB_LOCAL, STB_WEAK, STT_TLS,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[test]
fn resolver_ownership_uses_code_addends_with_or_without_dynamic_symbols() {
    for dynamic in [false, true] {
        let mut bytes = vec![0; 64 + 3 * SECTION_SIZE];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
        let rela = Rela { offset: 0x9000, sym: 0, kind: R_X86_64_IRELATIVE, addend: 0x1200 };
        let section = Section {
            kind: SHT_RELA,
            flags: SHF_ALLOC,
            offset: bytes.len() as u64,
            size: 24,
            link: if dynamic { 2 } else { 0 },
            ..Section::default()
        };
        bytes[64 + SECTION_SIZE..64 + 2 * SECTION_SIZE].copy_from_slice(&section.encode());
        if dynamic {
            let symbols = Section { kind: SHT_DYNSYM, ..Section::default() };
            bytes[64 + 2 * SECTION_SIZE..64 + 3 * SECTION_SIZE].copy_from_slice(&symbols.encode());
        }
        bytes.extend(rela.encode());
        let image = Image::parse(&bytes).unwrap();
        assert!(image.owns_indirect_resolver(&[(0x1200, 1, true)]));
        assert!(!image.owns_indirect_resolver(&[(0x11ff, 1, true)]));
        assert!(!image.owns_indirect_resolver(&[(0x1200, 1, false)]));
        assert!(!image.owns_indirect_resolver(&[(0x9000, 8, true)]));
        assert_eq!(image.dynamic_relocations().len(), usize::from(dynamic));
    }
}

fn fixture(entries: &[(&str, u8, u8, u32, u64)], extended: Option<&[u32]>) -> Vec<u8> {
    let mut strings = vec![0];
    let mut symbols = vec![0; SYMBOL_SIZE];
    for &(name, info, other, shndx, value) in entries {
        symbols.extend(Symbol { name: strings.len() as u32, info, other, shndx, value, size: 1 }.encode());
        strings.extend(name.bytes());
        strings.push(0);
    }
    let count = 3 + usize::from(extended.is_some());
    let mut bytes = vec![0; 64 + count * SECTION_SIZE];
    bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&(count as u16).to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    for (index, kind, payload, link) in [
        (1, SHT_STRTAB, strings, 0),
        (2, SHT_SYMTAB, symbols, 1),
        (3, SHT_SYMTAB_SHNDX, extended.unwrap_or_default().iter().flat_map(|v| v.to_le_bytes()).collect(), 2),
    ]
    .into_iter()
    .take(count - 1)
    {
        let section =
            Section { kind, offset: bytes.len() as u64, size: payload.len() as u64, link, ..Section::default() };
        let at = 64 + index * SECTION_SIZE;
        bytes[at..at + SECTION_SIZE].copy_from_slice(&section.encode());
        bytes.extend(payload);
    }
    bytes
}

fn names() -> FxHashSet<&'static [u8]> {
    [
        b"global".as_slice(),
        b"local",
        b"hidden",
        b"duplicate",
        b"tls",
        b"tls-duplicate",
        b"undefined",
        b"extended",
        b"glob",
    ]
    .into_iter()
    .collect()
}

#[test]
fn repeated_queries_keep_hidden_duplicate_tls_and_extended_symbols() {
    let bytes = fixture(
        &[
            ("global", STB_GLOBAL << 4, 0, 1, 17),
            ("local", STB_LOCAL << 4, 0, 1, 18),
            ("hidden", STB_LOCAL << 4, STV_HIDDEN, 1, 19),
            ("duplicate", STB_WEAK << 4, 0, 1, 20),
            ("duplicate", STB_WEAK << 4, 0, 1, 21),
            ("tls", STB_GLOBAL << 4 | STT_TLS, 0, 1, 7),
            ("tls-duplicate", STB_GLOBAL << 4 | STT_TLS, 0, 1, 8),
            ("tls-duplicate", STB_GLOBAL << 4 | STT_TLS, 0, 1, 9),
            ("undefined", STB_GLOBAL << 4, 0, 0, 0),
            ("extended", STB_GLOBAL << 4, 0, u32::from(SHN_XINDEX), 29),
        ],
        Some(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 70_001]),
    );
    let mut image = Image::parse(&bytes).unwrap();
    image.tls = Some(Tls { start: 0x1000, initialized: 0x1008, end: 0x1010, align: 8 });
    let names = names();
    let globals = image.globals(&names);
    for name in [b"local".as_slice(), b"undefined", b"glob"] {
        assert!(!globals.contains_key(name));
    }
    assert_eq!(globals[b"global".as_slice()].unwrap().value, 17);
    assert_eq!(globals[b"hidden".as_slice()].unwrap().value, 19);
    assert_eq!(globals[b"duplicate".as_slice()], None);
    assert_eq!(globals[b"tls-duplicate".as_slice()], None);
    assert_eq!(globals[b"tls".as_slice()].unwrap().value, 0x1007);
    assert_eq!(globals[b"extended".as_slice()].unwrap().shndx, 70_001);
    let decoded = image.symbols().unwrap();
    assert_eq!(decoded, image.elf.symbols(image.symtab.unwrap()).unwrap());
    assert_eq!(image.thread_locals(&names), [(b"tls".to_vec(), 0x1007)].into_iter().collect());
    assert_eq!(image.globals(&names), globals);
    assert_eq!(decoded.as_ptr(), image.symbols().unwrap().as_ptr());
}

#[test]
fn empty_queries_do_not_decode_the_output_symbols() {
    let bytes = fixture(&[("global", STB_GLOBAL << 4, 0, 1, 17)], None);
    let image = Image::parse(&bytes).unwrap();
    let empty = FxHashSet::default();
    assert!(image.globals(&empty).is_empty());
    assert!(image.thread_locals(&empty).is_empty());
    assert!(image.imports(&empty).is_empty());
    assert!(image.exports(&empty).is_empty());
    assert!(image.symbols.get().is_none());
}

#[test]
fn malformed_extended_indices_never_expose_partial_query_results() {
    let entries =
        [("tls", STB_GLOBAL << 4 | STT_TLS, 0, 1, 7), ("global", STB_GLOBAL << 4, 0, u32::from(SHN_XINDEX), 17)];
    for extended in [None, Some([0u32].as_slice())] {
        let bytes = fixture(&entries, extended);
        let mut image = Image::parse(&bytes).unwrap();
        image.tls = Some(Tls { start: 0x1000, initialized: 0x1008, end: 0x1010, align: 8 });
        assert!(image.globals(&names()).is_empty());
        assert!(image.thread_locals(&names()).is_empty());
        assert_eq!(image.symbols.get(), Some(&None));
    }
}

#[test]
fn each_output_image_decodes_its_own_symbol_values() {
    for value in [17, 91] {
        let bytes = fixture(&[("global", STB_GLOBAL << 4, 0, 1, value)], None);
        let image = Image::parse(&bytes).unwrap();
        assert_eq!(image.globals(&names())[b"global".as_slice()].unwrap().value, value);
    }
}

#[test]
fn an_aarch64_object_keeps_the_images_features_only_with_the_same_ones() {
    const NONE: &[u8] = &[0, 0, 0, 0];
    const BTI: &[u8] = &[1, 0, 0, 0];
    const BTI_PAC: &[u8] = &[3, 0, 0, 0];
    let of = |data: &'static [u8]| -> FxHashMap<u32, &[u8]> { std::iter::once((0xc000_0000, data)).collect() };
    let nothing = FxHashMap::default();
    assert!(merges_into(&of(BTI), &of(BTI), true, false));
    // Without BTI the image loses it; with PAC besides, the image may gain it.
    assert!(!merges_into(&of(NONE), &of(BTI), true, false));
    assert!(!merges_into(&of(BTI_PAC), &of(BTI), true, false));
    assert!(!merges_into(&of(BTI), &nothing, true, false));
    assert!(merges_into(&nothing, &nothing, true, false));
    assert!(merges_into(&nothing, &of(NONE), true, false));
    // The same type is another property on x86, which must match as bytes.
    assert!(!merges_into(&nothing, &of(NONE), false, false));
}

fn property_image(kind: u32, bits: u32) -> Vec<u8> {
    use bald_elf_replace_elf::{SEGMENT_SIZE, Segment};
    use bald_elf_types::{PF_R, PF_W, PT_GNU_STACK, SHT_NOTE};
    let sections = 64 + SEGMENT_SIZE;
    let mut bytes = vec![0; sections + 4 * SECTION_SIZE];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&(sections as u64).to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&4u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..sections]
        .copy_from_slice(&Segment { kind: PT_GNU_STACK, flags: PF_R | PF_W, ..Segment::default() }.encode());
    let names = b"\0.shstrtab\0.note.gnu.property\0.note.GNU-stack\0";
    let mut note: Vec<u8> = [4u32, 16, 5].into_iter().flat_map(u32::to_le_bytes).collect();
    note.extend(b"GNU\0");
    note.extend([kind, 4, bits, 0].into_iter().flat_map(u32::to_le_bytes));
    for (i, name, kind, flags, payload) in [
        (1, b".shstrtab".as_slice(), SHT_STRTAB, 0, names.as_slice()),
        (2, b".note.gnu.property", SHT_NOTE, SHF_ALLOC, note.as_slice()),
        (3, b".note.GNU-stack", 1, 0, b"".as_slice()),
    ] {
        let name = names.windows(name.len()).position(|w| w == name).unwrap() as u32;
        let header = Section {
            name,
            kind,
            flags,
            offset: bytes.len() as u64,
            size: payload.len() as u64,
            align: 8,
            ..Section::default()
        };
        bytes[sections + i * SECTION_SIZE..sections + (i + 1) * SECTION_SIZE].copy_from_slice(&header.encode());
        bytes.extend(payload);
    }
    bytes
}

#[test]
fn replacing_the_only_restricting_and_or_contributing_or_input_remerges_properties() {
    for (kind, before, after) in [(0xc000_0002, 1, 3), (0xc000_8002, 7, 1)] {
        let old_bytes = property_image(kind, before);
        let new_bytes = property_image(kind, after);
        let old = Image::parse(&old_bytes).unwrap();
        let new = Image::parse(&new_bytes).unwrap();
        // Merging the new contribution into the OLD aggregate leaves it
        // unchanged, but cannot prove removing the old contribution safe.
        assert!(merges_into(&properties(&new.elf).unwrap(), &properties(&old.elf).unwrap(), false, true));
        assert!(old.check_metadata(&new.elf, Some(super::notes(&old.elf))).is_err());
        assert!(old.check_metadata(&old.elf, Some(super::notes(&old.elf))).is_ok());
        // A genuinely added input is safe if it leaves the aggregate alone.
        assert!(old.check_metadata(&new.elf, None).is_ok());
    }
}

#[test]
fn an_equal_full_population_proof_preserves_the_original_contribution_check() {
    for (kind, aggregate, changed) in [(0xc000_0002, 1u32, 3u32), (0xc000_8002, 7, 1)] {
        let bytes = property_image(kind, aggregate);
        let edited = property_image(kind, changed);
        let mut image = Image::parse(&bytes).unwrap();
        let object = Image::parse(&edited).unwrap();
        assert!(image.verify_properties(&[(kind, changed.to_le_bytes().to_vec())]).is_err());
        assert!(!image.properties_verified);
        image.verify_properties(&[(kind, aggregate.to_le_bytes().to_vec())]).unwrap();
        assert!(image.check_metadata(&object.elf, Some(super::notes(&image.elf))).is_ok());
        let restrictive = property_image(kind, if kind == 0xc000_0002 { 0 } else { 15 });
        let restrictive = Image::parse(&restrictive).unwrap();
        assert!(image.check_metadata(&restrictive.elf, Some(super::notes(&image.elf))).is_err());
    }
}
