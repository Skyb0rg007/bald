//! What an image keeps of its objects' properties, and what a changed one may bring.
use bald_elf_replace_elf::{SECTION_SIZE, Section};
use bald_elf_replace_image::{Image, notes};
use bald_elf_replace_notes::{merges_into, properties};
use bald_elf_types::{SHF_ALLOC, SHT_STRTAB};
use rustc_hash::FxHashMap;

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
        assert!(old.check_metadata(&new.elf, Some(notes(&old.elf))).is_err());
        assert!(old.check_metadata(&old.elf, Some(notes(&old.elf))).is_ok());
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
        assert!(image.check_metadata(&object.elf, Some(notes(&image.elf))).is_ok());
        let restrictive = property_image(kind, if kind == 0xc000_0002 { 0 } else { 15 });
        let restrictive = Image::parse(&restrictive).unwrap();
        assert!(image.check_metadata(&restrictive.elf, Some(notes(&image.elf))).is_err());
    }
}
