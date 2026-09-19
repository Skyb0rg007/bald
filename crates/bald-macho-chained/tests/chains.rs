fn one_rebase(offset: u64) -> Vec<Fixup> {
    vec![Fixup {
        offset,
        kind: FixupKind::Rebase { target: 1 },
        auth: None,
    }]
}

use bald_macho_chain_encoding::DYLD_CHAINED_IMPORT;
use bald_macho_chain_encoding::DYLD_CHAINED_IMPORT_ADDEND;
use bald_macho_chain_encoding::DYLD_CHAINED_IMPORT_ADDEND64;
use bald_macho_chain_encoding::DYLD_CHAINED_PTR_START_NONE;
use bald_macho_chain_encoding::Fixup;
use bald_macho_chain_encoding::FixupKind;
use bald_macho_chain_encoding::Import;
use bald_macho_chain_encoding::ImportId;
use bald_macho_chain_encoding::SegmentSpan;
use bald_macho_chained::build;
use bald_macho_ids::DylibOrdinal;

fn hdr(b: &[u8]) -> (u32, u32, u32, u32, u32, u32, u32) {
    let g = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    (g(0), g(1), g(2), g(3), g(4), g(5), g(6))
}

/// The shape ld64 produces for a hello-world: one bind in __DATA_CONST,
/// one import, `pointer_format=6`, `page_size=0x4000`.
#[test]
fn matches_ld64_shape_for_a_single_bind() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![
        SegmentSpan {
            offset: 0,
            size: 0x4000,
        }, // __TEXT, no fixups
        SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }, // __DATA_CONST
    ];
    let mut fx = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Bind {
            import: ImportId::new(0),
            addend: 0,
        },
        auth: None,
    }];
    let imports = vec![Import {
        name: b"_printf".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();

    let (ver, starts, imps, syms, count, ifmt, sfmt) = hdr(&blob);
    assert_eq!((ver, count, ifmt, sfmt), (0, 1, DYLD_CHAINED_IMPORT, 0));
    // 28-byte header padded to 8 for the u64 inside starts_in_segment.
    assert_eq!(starts, 32);

    // starts_in_image: 2 segments, first has no fixups. Read everything
    // through `starts` — hardcoding 28 here is what broke when the header
    // gained its 8-byte alignment padding.
    let sb = starts as usize;
    let seg_count = u32::from_le_bytes(blob[sb..sb + 4].try_into().unwrap());
    assert_eq!(seg_count, 2);
    let o0 = u32::from_le_bytes(blob[sb + 4..sb + 8].try_into().unwrap());
    let o1 = u32::from_le_bytes(blob[sb + 8..sb + 12].try_into().unwrap());
    assert_eq!(
        o0, 0,
        "a segment with no fixups must have seg_info_offset 0"
    );
    let p = starts as usize + o1 as usize;
    let page_size = u16::from_le_bytes(blob[p + 4..p + 6].try_into().unwrap());
    let ptr_fmt = u16::from_le_bytes(blob[p + 6..p + 8].try_into().unwrap());
    let seg_off = u64::from_le_bytes(blob[p + 8..p + 16].try_into().unwrap());
    let pages = u16::from_le_bytes(blob[p + 20..p + 22].try_into().unwrap());
    let first = u16::from_le_bytes(blob[p + 22..p + 24].try_into().unwrap());
    assert_eq!(
        (page_size, ptr_fmt, seg_off, pages, first),
        (0x4000, 6, 0x4000, 1, 0)
    );

    // the import record and its name
    let rec = u32::from_le_bytes(blob[imps as usize..imps as usize + 4].try_into().unwrap());
    assert_eq!(rec & 0xff, 1, "lib_ordinal");
    assert_eq!((rec >> 8) & 1, 0, "weak");
    let noff = (rec >> 9) as usize;
    let s = &blob[syms as usize + noff..];
    assert_eq!(&s[..7], b"_printf");

    // and the slot itself: ld64 writes exactly 0x8000000000000000 here
    let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
    assert_eq!(slot, 0x8000_0000_0000_0000);
}

/// Several fixups on one page must form a chain: each `next` is the stride
/// in 4-byte units to the following one, and the last terminates with 0.
#[test]
fn chains_within_a_page_and_terminates() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let mut fx = vec![
        Fixup {
            offset: 0x4000,
            kind: FixupKind::Rebase { target: 0x1234 },
            auth: None,
        },
        Fixup {
            offset: 0x4008,
            kind: FixupKind::Rebase { target: 0x5678 },
            auth: None,
        },
        Fixup {
            offset: 0x4020,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend: 16,
            },
            auth: None,
        },
    ];
    let imports = vec![Import {
        name: b"_x".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
    let at = |o: usize| u64::from_le_bytes(image[o..o + 8].try_into().unwrap());
    let next = |v: u64| (v >> 51) & 0xfff;
    assert_eq!(
        next(at(0x4000)),
        2,
        "0x4000 -> 0x4008 is 8 bytes = 2 strides"
    );
    assert_eq!(
        next(at(0x4008)),
        6,
        "0x4008 -> 0x4020 is 24 bytes = 6 strides"
    );
    assert_eq!(next(at(0x4020)), 0, "last on the page terminates");
    assert_eq!(at(0x4000) & 0xF_FFFF_FFFF, 0x1234);
    assert_eq!(at(0x4000) >> 63, 0, "rebase");
    assert_eq!(at(0x4020) >> 63, 1, "bind");
    assert_eq!(at(0x4020) & 0xFF_FFFF, 0, "import ordinal");
    assert_eq!(
        (at(0x4020) >> 24) & 0xFF,
        16,
        "addend rides in the packed record"
    );
}

/// A page with no fixups is DYLD_CHAINED_PTR_START_NONE, and chains never
/// span pages — the last fixup on a page terminates even when another
/// follows on the next one.
#[test]
fn pages_are_independent() {
    let mut image = vec![0u8; 0x10000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0xC000,
    }]; // 3 pages
    let mut fx = vec![
        Fixup {
            offset: 0x4000,
            kind: FixupKind::Rebase { target: 1 },
            auth: None,
        },
        // nothing on page 1 (0x8000..0xC000)
        Fixup {
            offset: 0xC000,
            kind: FixupKind::Rebase { target: 2 },
            auth: None,
        },
    ];
    let blob = build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();
    let starts_off = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let o = u32::from_le_bytes(blob[starts_off + 4..starts_off + 8].try_into().unwrap()) as usize;
    let p = starts_off + o;
    let pages = u16::from_le_bytes(blob[p + 20..p + 22].try_into().unwrap());
    assert_eq!(pages, 3);
    let s = |i: usize| u16::from_le_bytes(blob[p + 22 + 2 * i..p + 24 + 2 * i].try_into().unwrap());
    assert_eq!(s(0), 0);
    assert_eq!(s(1), DYLD_CHAINED_PTR_START_NONE, "empty page");
    assert_eq!(s(2), 0);
    let at = |o: usize| u64::from_le_bytes(image[o..o + 8].try_into().unwrap());
    assert_eq!((at(0x4000) >> 51) & 0xfff, 0, "chain must not cross a page");
}

/// An addend outside 0..=255 forces the wider import format.
#[test]
fn large_addend_selects_the_wide_import_format() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let mut fx = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Bind {
            import: ImportId::new(0),
            addend: 4096,
        },
        auth: None,
    }];
    let imports = vec![Import {
        name: b"_x".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND));
    let record_addend = i32::from_le_bytes(
        blob[imports_off as usize + 4..imports_off as usize + 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(record_addend, 4096, "wide import lost its addend");
    let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
    assert_eq!((slot >> 24) & 0xff, 0, "wide addend also remained inline");
}

/// One symbol used with incompatible out-of-line addends needs distinct
/// import records; the inline +24 use can keep sharing the zero-addend one.
#[test]
fn multiple_addends_for_one_symbol_get_distinct_import_records() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let mut fx: Vec<Fixup> = [0, 24, 300, -8]
        .into_iter()
        .enumerate()
        .map(|(index, addend)| Fixup {
            offset: 0x4000 + (index * 8) as u64,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend,
            },
            auth: None,
        })
        .collect();
    let imports = vec![Import {
        name: b"_target".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
    assert_eq!(
        fx.iter()
            .map(|fixup| fixup.kind.clone())
            .collect::<Vec<_>>(),
        [0, 24, 300, -8]
            .map(|addend| FixupKind::Bind {
                import: ImportId::new(0),
                addend,
            })
            .to_vec(),
        "building must not replace input import ids with record ordinals",
    );
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (3, DYLD_CHAINED_IMPORT_ADDEND));

    let record_addend = |index: usize| {
        let start = imports_off as usize + index * 8 + 4;
        i32::from_le_bytes(blob[start..start + 4].try_into().unwrap())
    };
    assert_eq!(
        [record_addend(0), record_addend(1), record_addend(2)],
        [0, 300, -8]
    );

    let slot = |index: usize| {
        let start = 0x4000 + index * 8;
        u64::from_le_bytes(image[start..start + 8].try_into().unwrap())
    };
    let ordinal = |value: u64| value & 0xff_ffff;
    let addend = |value: u64| (value >> 24) & 0xff;
    assert_eq!(
        [
            ordinal(slot(0)),
            ordinal(slot(1)),
            ordinal(slot(2)),
            ordinal(slot(3))
        ],
        [0, 0, 1, 2]
    );
    assert_eq!(
        [
            addend(slot(0)),
            addend(slot(1)),
            addend(slot(2)),
            addend(slot(3))
        ],
        [0, 24, 0, 0]
    );
}

#[test]
fn addend_beyond_i32_uses_the_64_bit_import_format() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let addend = i64::from(i32::MAX) + 1;
    let mut fixups = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Bind {
            import: ImportId::new(0),
            addend,
        },
        auth: None,
    }];
    let imports = vec![Import {
        name: b"_target".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    let blob = build(&mut image, &segs, &mut fixups, &imports, 0x4000, false).unwrap();
    let (_, _, imports_off, _, count, format, _) = hdr(&blob);
    assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND64));
    let stored = u64::from_le_bytes(
        blob[imports_off as usize + 8..imports_off as usize + 16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(stored, addend.cast_unsigned());
}

/// The exact offsets `ld64` produced for a hello-world: a four-segment
/// image with one bind and one import. Decoded from a real binary with
/// `dyld_info`, so this is a compatibility assertion, not a restatement of
/// the encoder.
#[test]
fn reproduces_ld64_offsets_for_hello_world() {
    let mut image = vec![0u8; 0x8000];
    let segs = vec![
        SegmentSpan {
            offset: 0,
            size: 0x4000,
        }, // __PAGEZERO (no fixups)
        SegmentSpan {
            offset: 0,
            size: 0x4000,
        }, // __TEXT     (no fixups)
        SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }, // __DATA_CONST
        SegmentSpan {
            offset: 0x8000,
            size: 0x4000,
        }, // __LINKEDIT (no fixups)
    ];
    let mut fx = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Bind {
            import: ImportId::new(0),
            addend: 0,
        },
        auth: None,
    }];
    let imports = vec![Import {
        name: b"_printf".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
    let (_, starts, imps, syms, ..) = hdr(&blob);
    assert_eq!(
        (starts, imps, syms),
        (32, 80, 84),
        "must match ld64 byte for byte"
    );
    assert_eq!(blob.len(), 96, "ld64 emits a 96-byte blob for this image");
    // seg_info_offset table: only __DATA_CONST has fixups, at rel 24.
    let o = |i: usize| {
        u32::from_le_bytes(
            blob[starts as usize + 4 + 4 * i..starts as usize + 8 + 4 * i]
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!([o(0), o(1), o(2), o(3)], [0, 0, 24, 0]);
}

/// A rebase target's TOP BYTE survives into `high8` rather than being
/// masked off with the rest of the word.
///
/// The encoders are pure functions, so this holds on any host — worth
/// stating because the bug that motivated it (a target masked to its low
/// 36 bits, dropping the tag) was caught only by an integration test that
/// runs the image, and so skipped everywhere except a macOS arm64 host.
/// libc++ puts a tag there: `type_info::__type_name` carries its top bit
/// set when the name is non-unique, and losing it silently changes
/// `typeid(a) == typeid(b)` from a string compare to a pointer compare.
#[test]
fn rebase_keeps_the_tag_in_the_high_byte() {
    // Top bit set, exactly as libc++ marks a non-unique type_info name.
    const TAGGED: u64 = 0x8000_0000_0000_1234;
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let mut fx = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Rebase { target: TAGGED },
        auth: None,
    }];
    build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();

    let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
    assert_eq!(
        slot & 0xF_FFFF_FFFF,
        0x1234,
        "the low 36 bits are the target"
    );
    assert_eq!(
        (slot >> 36) & 0xFF,
        0x80,
        "high8 (bits 36..44) lost the tag: the target was masked to 36 bits",
    );
    assert_eq!(slot >> 63, 0, "still a rebase");
}

/// The same property for arm64e, whose rebase keeps 43 low bits and puts
/// `high8` at bit 43 — a separate code path that had the same masking.
#[test]
fn arm64e_rebase_keeps_the_tag_in_the_high_byte() {
    const TAGGED: u64 = 0x8000_0000_0000_1234;
    let mut image = vec![0u8; 0x8000];
    let segs = vec![SegmentSpan {
        offset: 0x4000,
        size: 0x4000,
    }];
    let mut fx = vec![Fixup {
        offset: 0x4000,
        kind: FixupKind::Rebase { target: TAGGED },
        auth: None,
    }];
    build(&mut image, &segs, &mut fx, &[], 0x4000, true).unwrap();

    let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
    assert_eq!(
        slot & 0x7FF_FFFF_FFFF,
        0x1234,
        "the low 43 bits are the target"
    );
    assert_eq!(
        (slot >> 43) & 0xFF,
        0x80,
        "high8 (bits 43..51) lost the tag: the target was masked to 43 bits",
    );
    assert_eq!(slot >> 63, 0, "unauthenticated");
    assert_eq!((slot >> 62) & 1, 0, "still a rebase");
}

#[test]
fn rejects_zero_or_unencodable_page_sizes() {
    let mut image = vec![0u8; 8];
    let segments = [SegmentSpan { offset: 0, size: 8 }];

    let error = build(&mut image, &segments, &mut one_rebase(0), &[], 0, false).unwrap_err();
    assert!(error.message().contains("nonzero"), "{error}");

    let error = build(
        &mut image,
        &segments,
        &mut one_rebase(0),
        &[],
        u64::from(u16::MAX) + 1,
        false,
    )
    .unwrap_err();
    assert!(error.message().contains("exceeds u16"), "{error}");
}

#[test]
fn rejects_page_counts_that_do_not_fit_the_format() {
    let mut image = vec![];
    let segments = [SegmentSpan {
        offset: 0,
        size: u64::from(u16::MAX) + 1,
    }];
    let error = build(&mut image, &segments, &mut [], &[], 1, false).unwrap_err();
    assert!(error.message().contains("exceeding u16"), "{error}");
}

#[test]
fn rejects_reserved_page_start_values() {
    let mut image = vec![0u8; 0x9000];
    let segments = [SegmentSpan {
        offset: 0,
        size: 0x9000,
    }];
    let error = build(
        &mut image,
        &segments,
        &mut one_rebase(0x8000),
        &[],
        0x9000,
        false,
    )
    .unwrap_err();
    assert!(error.message().contains("reserved values"), "{error}");
}

#[test]
fn rejects_duplicate_or_misaligned_chain_steps() {
    let mut image = vec![0u8; 0x100];
    let segments = [SegmentSpan {
        offset: 0,
        size: 0x100,
    }];
    let mut duplicate = [one_rebase(0).remove(0), one_rebase(0).remove(0)];
    let error = build(&mut image, &segments, &mut duplicate, &[], 0x100, false).unwrap_err();
    assert!(error.message().contains("nonzero 4-byte stride"), "{error}");

    let mut misaligned = [one_rebase(0).remove(0), one_rebase(6).remove(0)];
    let error = build(&mut image, &segments, &mut misaligned, &[], 0x100, false).unwrap_err();
    assert!(error.message().contains("nonzero 4-byte stride"), "{error}");
}

#[test]
fn rejects_fixups_covered_by_overlapping_spans() {
    let mut image = vec![0u8; 8];
    let segments = [
        SegmentSpan { offset: 0, size: 8 },
        SegmentSpan { offset: 0, size: 8 },
    ];
    let error = build(
        &mut image,
        &segments,
        &mut one_rebase(0),
        &[],
        0x1000,
        false,
    )
    .unwrap_err();
    assert!(
        error.message().contains("overlapping segment spans"),
        "{error}"
    );
}
