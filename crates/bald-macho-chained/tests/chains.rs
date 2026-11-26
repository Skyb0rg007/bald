use bald_macho_chain_encoding::{
    DYLD_CHAINED_IMPORT, DYLD_CHAINED_IMPORT_ADDEND, DYLD_CHAINED_IMPORT_ADDEND64, DYLD_CHAINED_PTR_START_NONE, Fixup,
    FixupKind, Import, ImportId, SegmentSpan,
};
use bald_macho_chained::build;
use bald_macho_ids::DylibOrdinal;

/// libc++ sets the top bit of a non-unique `type_info` name pointer.
const TAGGED: u64 = 0x8000_0000_0000_1234;

fn span(offset: u64, size: u64) -> SegmentSpan {
    SegmentSpan { offset, size, file_offset: offset }
}

fn rebase(offset: u64, target: u64) -> Fixup {
    Fixup { offset, kind: FixupKind::Rebase { target }, auth: None }
}

fn one_rebase(offset: u64) -> Vec<Fixup> {
    vec![rebase(offset, 1)]
}

fn bind_kind(addend: i64) -> FixupKind {
    FixupKind::Bind { import: ImportId::new(0), addend }
}

fn bind(offset: u64, addend: i64) -> Fixup {
    Fixup { offset, kind: bind_kind(addend), auth: None }
}

fn import(name: &[u8]) -> Vec<Import> {
    vec![Import { name: name.to_vec(), lib_ordinal: DylibOrdinal::from_raw(1), weak: false }]
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn hdr(b: &[u8]) -> (u32, u32, u32, u32, u32, u32, u32) {
    let g = |i: usize| u32_at(b, i * 4);
    (g(0), g(1), g(2), g(3), g(4), g(5), g(6))
}

/// The shape ld64 produces for a hello-world: one bind in __DATA_CONST,
/// one import, `pointer_format=6`, `page_size=0x4000`.
#[test]
fn matches_ld64_shape_for_a_single_bind() {
    let mut image = vec![0u8; 0x8000];
    // __TEXT (no fixups), __DATA_CONST
    let segs = [span(0, 0x4000), span(0x4000, 0x4000)];
    let mut fx = [bind(0x4000, 0)];
    let blob = build(&mut image, &segs, &mut fx, &import(b"_printf"), 0x4000, false).unwrap();

    let (ver, starts, imps, syms, count, ifmt, sfmt) = hdr(&blob);
    assert_eq!((ver, count, ifmt, sfmt), (0, 1, DYLD_CHAINED_IMPORT, 0));
    // 28-byte header padded to 8 for the u64 inside starts_in_segment.
    assert_eq!(starts, 32);

    // starts_in_image: 2 segments, first has no fixups.
    let sb = starts as usize;
    assert_eq!(u32_at(&blob, sb), 2);
    assert_eq!(u32_at(&blob, sb + 4), 0, "a segment with no fixups must have seg_info_offset 0");
    let p = sb + u32_at(&blob, sb + 8) as usize;
    assert_eq!(
        (
            u16_at(&blob, p + 4),
            u16_at(&blob, p + 6),
            u64_at(&blob, p + 8),
            u16_at(&blob, p + 20),
            u16_at(&blob, p + 22),
        ),
        (0x4000, 6, 0x4000, 1, 0)
    );

    let rec = u32_at(&blob, imps as usize);
    assert_eq!(rec & 0xff, 1, "lib_ordinal");
    assert_eq!((rec >> 8) & 1, 0, "weak");
    let noff = (rec >> 9) as usize;
    let s = &blob[syms as usize + noff..];
    assert_eq!(&s[..7], b"_printf");

    // ld64 writes exactly 0x8000000000000000 into the slot.
    assert_eq!(u64_at(&image, 0x4000), 0x8000_0000_0000_0000);
}

/// Several fixups on one page must form a chain: each `next` is the stride
/// in 4-byte units to the following one, and the last terminates with 0.
#[test]
fn chains_within_a_page_and_terminates() {
    let mut image = vec![0u8; 0x8000];
    let segs = [span(0x4000, 0x4000)];
    let mut fx = [rebase(0x4000, 0x1234), rebase(0x4008, 0x5678), bind(0x4020, 16)];
    build(&mut image, &segs, &mut fx, &import(b"_x"), 0x4000, false).unwrap();
    let at = |o: usize| u64_at(&image, o);
    let next = |v: u64| (v >> 51) & 0xfff;
    assert_eq!(next(at(0x4000)), 2, "0x4000 -> 0x4008 is 8 bytes = 2 strides");
    assert_eq!(next(at(0x4008)), 6, "0x4008 -> 0x4020 is 24 bytes = 6 strides");
    assert_eq!(next(at(0x4020)), 0, "last on the page terminates");
    assert_eq!(at(0x4000) & 0xF_FFFF_FFFF, 0x1234);
    assert_eq!(at(0x4000) >> 63, 0, "rebase");
    assert_eq!(at(0x4020) >> 63, 1, "bind");
    assert_eq!(at(0x4020) & 0xFF_FFFF, 0, "import ordinal");
    assert_eq!((at(0x4020) >> 24) & 0xFF, 16, "addend rides in the packed record");
}

/// A page with no fixups is DYLD_CHAINED_PTR_START_NONE, and chains never
/// span pages.
#[test]
fn pages_are_independent() {
    let mut image = vec![0u8; 0x10000];
    let segs = [span(0x4000, 0xC000)]; // 3 pages
    // Nothing on page 1 (0x8000..0xC000).
    let mut fx = [rebase(0x4000, 1), rebase(0xC000, 2)];
    let blob = build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();
    let starts_off = u32_at(&blob, 4) as usize;
    let p = starts_off + u32_at(&blob, starts_off + 4) as usize;
    assert_eq!(u16_at(&blob, p + 20), 3);
    let s = |i: usize| u16_at(&blob, p + 22 + 2 * i);
    assert_eq!(s(0), 0);
    assert_eq!(s(1), DYLD_CHAINED_PTR_START_NONE, "empty page");
    assert_eq!(s(2), 0);
    assert_eq!((u64_at(&image, 0x4000) >> 51) & 0xfff, 0, "chain must not cross a page");
}

/// An addend outside 0..=255 forces the wider import format.
#[test]
fn large_addend_selects_the_wide_import_format() {
    let mut image = vec![0u8; 0x8000];
    let segs = [span(0x4000, 0x4000)];
    let mut fx = [bind(0x4000, 4096)];
    let blob = build(&mut image, &segs, &mut fx, &import(b"_x"), 0x4000, false).unwrap();
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND));
    let record_addend = u32_at(&blob, imports_off as usize + 4).cast_signed();
    assert_eq!(record_addend, 4096, "wide import lost its addend");
    let slot = u64_at(&image, 0x4000);
    assert_eq!((slot >> 24) & 0xff, 0, "wide addend also remained inline");
}

/// One symbol used with incompatible out-of-line addends needs distinct
/// import records; the inline +24 use can keep sharing the zero-addend one.
#[test]
fn multiple_addends_for_one_symbol_get_distinct_import_records() {
    let mut image = vec![0u8; 0x8000];
    let segs = [span(0x4000, 0x4000)];
    let addends = [0, 24, 300, -8];
    let mut fx: Vec<Fixup> = (0..).zip(addends).map(|(index, addend)| bind(0x4000 + index * 8, addend)).collect();
    let blob = build(&mut image, &segs, &mut fx, &import(b"_target"), 0x4000, false).unwrap();
    assert_eq!(
        fx.iter().map(|fixup| fixup.kind.clone()).collect::<Vec<_>>(),
        addends.map(bind_kind),
        "building must not replace input import ids with record ordinals",
    );
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (3, DYLD_CHAINED_IMPORT_ADDEND));

    let record_addend = |index: usize| u32_at(&blob, imports_off as usize + index * 8 + 4).cast_signed();
    assert_eq!([0, 1, 2].map(record_addend), [0, 300, -8]);

    let slots = [0, 1, 2, 3].map(|index| u64_at(&image, 0x4000 + index * 8));
    assert_eq!(slots.map(|value| value & 0xff_ffff), [0, 0, 1, 2]);
    assert_eq!(slots.map(|value| (value >> 24) & 0xff), [0, 24, 0, 0]);
}

#[test]
fn addend_beyond_i32_uses_the_64_bit_import_format() {
    let mut image = vec![0u8; 0x8000];
    let segs = [span(0x4000, 0x4000)];
    let addend = i64::from(i32::MAX) + 1;
    let mut fixups = [bind(0x4000, addend)];
    let blob = build(&mut image, &segs, &mut fixups, &import(b"_target"), 0x4000, false).unwrap();
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND64));
    assert_eq!(u64_at(&blob, imports_off as usize + 8), addend.cast_unsigned());
}

/// The exact offsets `ld64` produced for a hello-world, decoded from a real
/// binary with `dyld_info`.
#[test]
fn reproduces_ld64_offsets_for_hello_world() {
    let mut image = vec![0u8; 0x8000];
    // __PAGEZERO, __TEXT, __DATA_CONST, __LINKEDIT; only __DATA_CONST has fixups.
    let segs = [span(0, 0x4000), span(0, 0x4000), span(0x4000, 0x4000), span(0x8000, 0x4000)];
    let mut fx = [bind(0x4000, 0)];
    let blob = build(&mut image, &segs, &mut fx, &import(b"_printf"), 0x4000, false).unwrap();
    let (_, starts, imps, syms, ..) = hdr(&blob);
    assert_eq!((starts, imps, syms), (32, 80, 84), "must match ld64 byte for byte");
    assert_eq!(blob.len(), 96, "ld64 emits a 96-byte blob for this image");
    // seg_info_offset table: only __DATA_CONST has fixups, at rel 24.
    let o = |i: usize| u32_at(&blob, starts as usize + 4 + 4 * i);
    assert_eq!([o(0), o(1), o(2), o(3)], [0, 0, 24, 0]);
}

/// A rebase target's top byte (a libc++ `type_info` name tag) survives into
/// `high8` rather than being masked off.
#[test]
fn rebase_keeps_the_tag_in_the_high_byte() {
    let mut image = vec![0u8; 0x8000];
    let mut fx = [rebase(0x4000, TAGGED)];
    build(&mut image, &[span(0x4000, 0x4000)], &mut fx, &[], 0x4000, false).unwrap();

    let slot = u64_at(&image, 0x4000);
    assert_eq!(slot & 0xF_FFFF_FFFF, 0x1234, "the low 36 bits are the target");
    assert_eq!((slot >> 36) & 0xFF, 0x80, "high8 (bits 36..44) lost the tag: the target was masked to 36 bits",);
    assert_eq!(slot >> 63, 0, "still a rebase");
}

/// The same property for arm64e, whose rebase keeps 43 low bits and puts
/// `high8` at bit 43.
#[test]
fn arm64e_rebase_keeps_the_tag_in_the_high_byte() {
    let mut image = vec![0u8; 0x8000];
    let mut fx = [rebase(0x4000, TAGGED)];
    build(&mut image, &[span(0x4000, 0x4000)], &mut fx, &[], 0x4000, true).unwrap();

    let slot = u64_at(&image, 0x4000);
    assert_eq!(slot & 0x7FF_FFFF_FFFF, 0x1234, "the low 43 bits are the target");
    assert_eq!((slot >> 43) & 0xFF, 0x80, "high8 (bits 43..51) lost the tag: the target was masked to 43 bits",);
    assert_eq!(slot >> 63, 0, "unauthenticated");
    assert_eq!((slot >> 62) & 1, 0, "still a rebase");
}

#[test]
fn rejects_zero_or_unencodable_page_sizes() {
    let mut image = vec![0u8; 8];
    let segments = [span(0, 8)];
    for (page_size, message) in [(0, "nonzero"), (u64::from(u16::MAX) + 1, "exceeds u16")] {
        let error = build(&mut image, &segments, &mut one_rebase(0), &[], page_size, false).unwrap_err();
        assert!(error.message().contains(message), "{error}");
    }
}

#[test]
fn rejects_page_counts_that_do_not_fit_the_format() {
    let last = u64::from(u16::MAX) + 1;
    let mut image = vec![0u8; last as usize + 8];
    let segments = [span(0, last + 8)];
    let mut fixups = [rebase(0, 0), rebase(last, 0)];
    let error = build(&mut image, &segments, &mut fixups, &[], 1, false).unwrap_err();
    assert!(error.message().contains("exceeding u16"), "{error}");
}

/// A segment's page starts run through its last page with a fixup, as lld
/// writes them, so a large zerofill tail costs nothing; and a slot is
/// written where its segment's data is in the file, not at its runtime
/// offset.
#[test]
fn pages_stop_at_the_last_fixup_and_slots_land_at_file_offsets() {
    let mut image = vec![0u8; 0x8000];
    let segments = [SegmentSpan { offset: 0x4000_0000, size: 0x4000_0000, file_offset: 0x4000 }];
    let mut fixups = one_rebase(0x4000_0010);
    let blob = build(&mut image, &segments, &mut fixups, &[], 0x4000, false).unwrap();
    assert_ne!(u64_at(&image, 0x4010), 0, "the slot is not at its file offset");
    let (_, starts, ..) = hdr(&blob);
    let segment_info = starts as usize + u32_at(&blob, starts as usize + 4) as usize;
    assert_eq!(u16_at(&blob, segment_info + 20), 1, "page_count");
}

#[test]
fn rejects_reserved_page_start_values() {
    let mut image = vec![0u8; 0x9000];
    let segments = [span(0, 0x9000)];
    let error = build(&mut image, &segments, &mut one_rebase(0x8000), &[], 0x9000, false).unwrap_err();
    assert!(error.message().contains("reserved values"), "{error}");
}

#[test]
fn rejects_duplicate_or_misaligned_chain_steps() {
    let mut image = vec![0u8; 0x100];
    let segments = [span(0, 0x100)];
    for second in [0, 6] {
        let mut fixups = [rebase(0, 1), rebase(second, 1)];
        let error = build(&mut image, &segments, &mut fixups, &[], 0x100, false).unwrap_err();
        assert!(error.message().contains("nonzero 4-byte stride"), "{error}");
    }
}

#[test]
fn rejects_fixups_covered_by_overlapping_spans() {
    let mut image = vec![0u8; 8];
    let segments = [span(0, 8), span(0, 8)];
    let error = build(&mut image, &segments, &mut one_rebase(0), &[], 0x1000, false).unwrap_err();
    assert!(error.message().contains("overlapping segment spans"), "{error}");
}

#[test]
fn old_target_uses_absolute_rebases_and_legacy_pointer_format() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![span(0, 0x8000)];
    let mut fx = one_rebase(0x4000);
    fx[0].kind = FixupKind::Rebase { target: 0x1234 };
    let blob =
        bald_macho_chained::build_for_target(&mut image, &segs, &mut fx, &[], 0x4000, false, Some(0x1_0000_0000))
            .unwrap();
    assert_eq!(u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap()) & 0xf_ffff_ffff, 0x1_0000_1234);
    let starts = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let segment = starts + u32::from_le_bytes(blob[starts + 4..starts + 8].try_into().unwrap()) as usize;
    assert_eq!(u16::from_le_bytes(blob[segment + 6..segment + 8].try_into().unwrap()), 2);
}

/// Page bounds near the top of the address space must not overflow, and
/// unsorted fixups are sorted in place before chaining.
#[test]
fn high_segment_addresses_chain_without_overflow() {
    let base = u64::MAX - 511;
    let mut image = vec![0u8; 512];
    let segments = [SegmentSpan { offset: base, size: 511, file_offset: 0 }];
    let mut fixups = [rebase(base + 16, 0x30), rebase(base + 8, 0x20), rebase(base, 0x10)];
    let blob = build(&mut image, &segments, &mut fixups, &[], 0x1000, false).unwrap();
    assert_eq!(fixups.map(|fixup| fixup.offset), [base, base + 8, base + 16]);
    assert!([0, 8, 16].iter().all(|&at| u64_at(&image, at) != 0));
    let (_, starts, ..) = hdr(&blob);
    let segment_info = starts as usize + u32_at(&blob, starts as usize + 4) as usize;
    assert_eq!(u16_at(&blob, segment_info + 20), 1, "page_count");
}

/// A segment with an even page count has a 26-byte record; the next
/// segment's record must still start 8-aligned for its u64 field.
#[test]
fn segment_records_stay_eight_byte_aligned() {
    let mut image = vec![0u8; 0x10000];
    let segs = [span(0, 0x8000), span(0x8000, 0x4000), span(0xC000, 0x4000)];
    let mut fx = [rebase(0, 1), rebase(0x4000, 2), rebase(0x8000, 3), rebase(0xC000, 4)];
    let blob = build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();
    let (_, starts, ..) = hdr(&blob);
    let starts = starts as usize;
    let offsets: Vec<_> = (0..3).map(|i| u32_at(&blob, starts + 4 + 4 * i) as usize).collect();
    assert_eq!(u16_at(&blob, starts + offsets[0] + 20), 2, "page_count");
    for (i, &offset) in offsets.iter().enumerate() {
        assert_eq!((starts + offset) % 8, 0, "segment {i} record is misaligned");
        assert_eq!(u64_at(&blob, starts + offset + 8), segs[i].offset);
    }
}
