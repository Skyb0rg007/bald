use anyhow::{Context, Result, ensure};
use bald_codeview_types::u32_at;
use bald_pdb_globals::globals::GlobalsHash;
const GSI_BUCKETS: usize = 4096;

fn reference(gsi: &[u8]) -> Result<Vec<Vec<u32>>> {
    ensure!(u32_at(gsi, 0)? == u32::MAX, "unsupported globals hash");
    ensure!(
        u32_at(gsi, 4)? == 0xeffe0000u32 + 19990810,
        "unsupported globals hash version"
    );
    let size = u32_at(gsi, 8)? as usize;
    ensure!(size.is_multiple_of(8), "partial globals hash record");
    let bucket_size = u32_at(gsi, 12)? as usize;
    ensure!(
        (516..=516 + GSI_BUCKETS * 4).contains(&bucket_size)
            && (bucket_size - 516).is_multiple_of(4),
        "invalid globals bucket size"
    );
    ensure!(
        gsi.len().checked_sub(16 + bucket_size) == Some(size),
        "globals hash size mismatch"
    );
    let records = gsi.get(16..16 + size).context("truncated globals hash")?;
    let record_count = records.len() / 8;
    let bitmap = 16 + size;
    let mut starts = bitmap + 516;
    let mut buckets = vec![Vec::new(); GSI_BUCKETS];
    // Visit occupied bits instead of testing every bucket. The outer
    // stream-size check already bounds this complete fixed bitmap.
    let mut present = Vec::with_capacity((bucket_size - 516) / 4);
    for (word, bytes) in gsi[bitmap..bitmap + 512]
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
    {
        let mut bits = u32::from_le_bytes(*bytes);
        while bits != 0 {
            let b = word * 32 + bits.trailing_zeros() as usize;
            let start = u32_at(gsi, starts)? as usize;
            ensure!(start.is_multiple_of(12), "unaligned globals bucket start");
            present.push((b, start / 12));
            starts += 4;
            bits &= bits - 1;
        }
    }
    ensure!(
        u32_at(gsi, bitmap + 512)? == 0,
        "reserved globals bucket is occupied"
    );
    ensure!(starts == gsi.len(), "globals bitmap/count mismatch");
    ensure!(
        present.first().map_or(records.is_empty(), |p| p.1 == 0),
        "unreachable globals hash records"
    );
    for (i, &(b, first)) in present.iter().enumerate() {
        let last = present.get(i + 1).map_or(record_count, |next| next.1);
        ensure!(first < last, "empty or reversed globals bucket");
        let source = records
            .get(first * 8..last * 8)
            .context("invalid globals hash bucket")?;
        // Decode directly into the final bucket. Avoid a temporary flat
        // offset vector and copying every offset a second time.
        let mut offsets = Vec::with_capacity(last - first);
        for entry in source.as_chunks::<8>().0 {
            offsets.push(
                u32::from_le_bytes(entry[..4].try_into().unwrap())
                    .checked_sub(1)
                    .context("invalid globals hash entry")?,
            );
        }
        buckets[b] = offsets;
    }
    Ok(buckets)
}

fn wire(records: &[u32], present: &[(usize, u32)], tail: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [
        u32::MAX,
        0xeffe0000u32 + 19990810,
        (records.len() * 8 + tail) as u32,
        516 + present.len() as u32 * 4,
    ] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for &offset in records {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    out.extend(std::iter::repeat_n(0x5a, tail));
    let mut bitmap = [0u32; 129];
    for &(bucket, _) in present {
        bitmap[bucket / 32] |= 1 << (bucket % 32);
    }
    for word in bitmap {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for &(_, start) in present {
        out.extend_from_slice(&start.to_le_bytes());
    }
    out
}
fn check(input: &[u8]) {
    let actual = GlobalsHash::parse(input)
        .map(|hash| hash.encode().unwrap())
        .map_err(|e| e.to_string());
    let expected = reference(input)
        .map(|buckets| {
            let mut records = Vec::new();
            let mut present = Vec::new();
            for (b, offsets) in buckets.into_iter().enumerate() {
                if !offsets.is_empty() {
                    present.push((b, (records.len() * 12) as u32));
                    records.extend(offsets.into_iter().map(|o| o + 1));
                }
            }
            wire(&records, &present, 0)
        })
        .map_err(|e| e.to_string());
    assert_eq!(actual, expected);
}
#[test]
fn bitmap_scan_preserves_results_at_field_and_alignment_boundaries() {
    for count in [0, 1, 8, 256, 4096, 16384] {
        let records: Vec<_> = (0..count)
            .map(|i| if i % 11 == 0 { u32::MAX } else { i as u32 + 1 })
            .collect();
        for tail in 0..8 {
            for present in [
                vec![],
                vec![(0, 0)],
                vec![(31, 0), (32, (count / 2 * 12) as u32)],
                vec![(4095, (count * 12) as u32)],
            ] {
                let bytes = wire(&records, &present, tail);
                check(&bytes);
                let mut shifted = vec![0x5a; 7];
                shifted.extend_from_slice(&bytes);
                check(&shifted[7..]);
            }
        }
    }
}
#[test]
fn full_bitmap_words_and_invalid_empty_ranges_match_reference() {
    let present: Vec<_> = (0..GSI_BUCKETS)
        .map(|bucket| (bucket, (bucket * 12) as u32))
        .collect();
    let records: Vec<_> = (1..=GSI_BUCKETS as u32).collect();
    check(&wire(&records, &present, 0));
    for bytes in [
        wire(&[], &[(0, 0)], 0),
        wire(&[1, 2, 3], &[(0, 0), (1, 0)], 0),
    ] {
        check(&bytes);
        assert!(GlobalsHash::parse(&bytes).is_err());
    }
}

#[test]
fn bitmap_scan_preserves_error_order_and_truncation_behavior() {
    let records: Vec<_> = (1..=17).collect();
    let bytes = wire(&records, &[(0, 0), (31, 60), (4095, 120)], 0);
    assert!(GlobalsHash::parse(&bytes).is_ok());
    for length in 0..=bytes.len() {
        check(&bytes[..length]);
    }
    for zero in [0, 8, 16] {
        for present in [vec![], vec![(0, 12)], vec![(4095, 1200)]] {
            let mut bad = records.clone();
            bad[zero] = 0;
            let bytes = wire(&bad, &present, 0);
            check(&bytes);
            check(&bytes[..16 + records.len() * 8]);
        }
    }
    let mut short = wire(&records, &[(0, 0)], 0);
    let bitmap = 16 + records.len() * 8;
    short[bitmap..bitmap + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    check(&short);
    short[bitmap + 516..bitmap + 520].copy_from_slice(&1u32.to_le_bytes());
    check(&short);
    for starts in [[0, 1200], [120, 12], [u32::MAX, u32::MAX]] {
        check(&wire(&records, &[(0, starts[0]), (32, starts[1])], 0));
    }
}
