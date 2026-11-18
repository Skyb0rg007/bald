use bald_pe_incr_common::{Arena, allocate, codec, key};
use bald_pe_incr_model::OutputState;
fn output() -> OutputState {
    OutputState {
        name: b".bss".to_vec(),
        chars: 0xc0000080,
        rva: 0x3000,
        file_off: 0,
        size: 65536,
        raw: 65536,
        reserve: (128, 65536),
        cursor: 128,
    }
}
#[test]
fn coalesced_growth_shrink_and_alignment_changes_keep_owned_storage_bounded() {
    let mut out = output();
    let mut prior = None;
    for size in 1..4096 {
        let allocation = allocate(4, &mut out, prior, size, size.next_power_of_two().clamp(1, 16)).unwrap();
        assert!(allocation.arena.valid(&out));
        assert!(allocation.arena.capacity >= size);
        let cursor = out.cursor;
        for smaller in [1, size / 2 + 1, size] {
            let reused = allocate(4, &mut out, Some(allocation.arena), smaller, 1).unwrap();
            assert_eq!(reused.rva, allocation.rva);
            assert_eq!(out.cursor, cursor);
        }
        prior = Some(allocation.arena);
    }
    assert!(out.cursor < 128 + 4 * 4096, "unbounded COMMON allocation history: {}", out.cursor);
    let allocation = allocate(4, &mut out, prior, 1024, 8192).unwrap();
    assert!(allocation.rva.is_multiple_of(8192));
    assert!(allocation.arena.valid(&out));
}
#[test]
fn exhausted_and_foreign_allocations_never_mutate_the_output_cursor() {
    let mut out = output();
    for (size, alignment, prior) in [
        (0, 1, None),
        (u64::MAX, 1, None),
        (17, 3, None),
        (u64::from(u32::MAX), 16, None),
        (17, 16, Some(Arena { output: 5, offset: 0, capacity: 16, alignment: 16 })),
        (17, 16, Some(Arena { output: 4, offset: 128, capacity: 32, alignment: 16 })),
    ] {
        let cursor = out.cursor;
        assert!(allocate(4, &mut out, prior, size, alignment).is_err());
        assert_eq!(out.cursor, cursor);
    }
    let allocation = allocate(4, &mut out, None, 32, 16).unwrap();
    let cursor = out.cursor;
    let mut wrong = allocation.arena;
    wrong.offset += 1;
    assert!(allocate(4, &mut out, Some(wrong), 16, 1).is_err());
    assert_eq!(out.cursor, cursor);
    out.cursor = out.reserve.1 + 1;
    assert!(allocate(4, &mut out, None, 16, 16).is_err());
    assert_eq!(out.cursor, out.reserve.1 + 1);
}
#[test]
fn the_last_available_bytes_work_without_optional_growth_room() {
    let mut out = output();
    out.cursor = out.reserve.1 - 32;
    let allocation = allocate(4, &mut out, None, 32, 16).unwrap();
    assert_eq!(allocation.arena.capacity, 32);
    assert_eq!(out.cursor, out.reserve.1);
}
#[test]
fn arithmetic_failures_do_not_publish_a_partial_allocation() {
    let mut out = output();
    out.rva = u64::MAX - 128;
    let cursor = out.cursor;
    assert!(allocate(4, &mut out, None, 64, 64).is_err());
    assert_eq!(out.cursor, cursor);
    out.rva = 0;
    assert!(allocate(4, &mut out, None, 32, 16).is_err());
    assert_eq!(out.cursor, cursor);
}
#[test]
fn fixed_arena_rows_reject_torn_and_ambiguous_coordinates() {
    let row = Arena { output: 4, offset: 32, capacity: 64, alignment: 16 };
    let bytes = codec::encode(row).unwrap();
    assert_eq!(codec::decode(&bytes), Some(row));
    for end in 0..bytes.len() {
        assert!(codec::decode(&bytes[..end]).is_none());
    }
    for at in [0, 12] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        assert!(codec::decode(&bad).is_none());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(codec::decode(&extra).is_none());
    for bad in [Arena { capacity: 0, ..row }, Arena { alignment: 3, ..row }, Arena { offset: u64::MAX, ..row }] {
        assert!(codec::encode(bad).is_none());
    }
    assert_ne!(key([1; 16], 7), key([2; 16], 7));
    assert_ne!(key([1; 16], 7), key([1; 16], 8));
}

#[test]
fn original_merged_common_can_follow_the_growth_reserve() {
    let mut out = output();
    out.size = 2048;
    out.reserve = (128, 1024);
    out.cursor = 128;
    let original = Arena { output: 4, offset: 1536, capacity: 64, alignment: 512 };
    assert!(original.valid(&out));
    let reused = allocate(4, &mut out, Some(original), 32, 16).unwrap();
    assert_eq!(reused.arena, original);
    assert_eq!(out.cursor, 128);
    let unclaimed = Arena { offset: 512, ..original };
    assert!(!unclaimed.valid(&out));
    let grown = allocate(4, &mut out, Some(original), 128, 16).unwrap();
    assert!(grown.arena.offset + grown.arena.capacity <= out.reserve.1);
}
