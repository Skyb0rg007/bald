#![cfg(target_os = "macos")]

use std::io::{Read, Seek, SeekFrom, Write};

#[test]
fn dense_and_sparse_batches_keep_write_order_and_untouched_pages() {
    let size = (3 << 20) + 37;
    let original: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&original).unwrap();
    let mut output = tempfile::tempfile().unwrap();
    output.write_all(&original).unwrap();
    let dense = vec![7; (2 << 20) + 123];
    let restore = original[32768..49152].to_vec();
    let writes = [
        (17, dense.as_slice()),
        (32768, restore.as_slice()),
        (19, &[8; 71][..]),
        ((size - 19) as u64, &[9; 19][..]),
    ];
    let mut expected = original.clone();
    for &(at, bytes) in &writes {
        expected[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }
    bald_output_clone::write(&output, &source, &writes, size as u64).unwrap();
    output.rewind().unwrap();
    let mut actual = Vec::new();
    output.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, expected);
    let mut fresh = tempfile::tempfile().unwrap();
    bald_output_clone::rewrite(&fresh, &source, &writes, size as u64).unwrap();
    fresh.rewind().unwrap();
    actual.clear();
    fresh.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, expected);
    source.rewind().unwrap();
    actual.clear();
    source.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, original);
}

#[test]
fn growing_patch_zero_fills_new_gaps_and_rejects_invalid_extents_before_mutation() {
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&[1; 37]).unwrap();
    let mut output = tempfile::tempfile().unwrap();
    output.write_all(&[1; 37]).unwrap();
    let size = (1 << 20) + 7;
    bald_output_clone::write(&output, &source, &[(size - 3, &[2; 3])], size).unwrap();
    output.rewind().unwrap();
    let mut actual = Vec::new();
    output.read_to_end(&mut actual).unwrap();
    assert_eq!(&actual[..37], &[1; 37]);
    assert!(actual[37..size as usize - 3].iter().all(|&b| b == 0));
    assert_eq!(&actual[size as usize - 3..], &[2; 3]);
    assert!(bald_output_clone::write(&output, &source, &[(u64::MAX, &[3])], 3).is_err());
    assert_eq!(output.metadata().unwrap().len(), size);
    output.seek(SeekFrom::Start(size - 3)).unwrap();
    let mut tail = [0; 3];
    output.read_exact(&mut tail).unwrap();
    assert_eq!(tail, [2; 3]);
}

#[test]
fn fresh_dense_rewrites_preserve_zero_reserves_and_patches_inside_them() {
    let size = (7 << 20) + 37;
    let mut original = vec![0; size];
    original[..100].fill(1);
    original[size - 100..].fill(2);
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&original).unwrap();
    let mut fresh = tempfile::tempfile().unwrap();
    let writes = [((3 << 20) - 7, &[3; 21][..]), (0, &[0; 100][..])];
    let mut expected = original;
    for &(at, bytes) in &writes {
        expected[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }
    bald_output_clone::rewrite(&fresh, &source, &writes, size as u64).unwrap();
    let mut actual = Vec::new();
    fresh.read_to_end(&mut actual).unwrap();
    assert!(actual == expected);
    assert_eq!(fresh.metadata().unwrap().len(), size as u64);
}

#[test]
fn fragmented_dense_batches_cross_vector_limits_and_keep_zero_batches_sparse() {
    let batch = 1 << 20;
    let size = 3 * batch + 43;
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&vec![9; size]).unwrap();
    let mut replacement: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    replacement[batch..2 * batch].fill(0);
    // More than 1024 vectors in a batch, with slices straddling batch edges
    // and a short final batch. The ordinary overlay tests cover overlaps.
    let writes: Vec<_> = replacement
        .chunks(257)
        .enumerate()
        .map(|(i, bytes)| ((i * 257) as u64, bytes))
        .collect();
    let mut fresh = tempfile::tempfile().unwrap();
    bald_output_clone::rewrite(&fresh, &source, &writes, size as u64).unwrap();
    let mut actual = Vec::new();
    fresh.read_to_end(&mut actual).unwrap();
    assert!(actual == replacement);
    assert!(bald_output_clone::rewrite(&fresh, &source, &[(u64::MAX, &[1])], 1).is_err());
    fresh.rewind().unwrap();
    actual.clear();
    fresh.read_to_end(&mut actual).unwrap();
    assert!(actual == replacement);
}

#[test]
fn verified_zero_batches_preserve_nonzero_neighbors_and_reject_bad_ranges() {
    let batch = 1 << 20;
    let mut original = vec![7; 4 * batch + 37];
    original[batch..3 * batch].fill(0);
    let mut source = tempfile::tempfile().unwrap();
    source.write_all(&original).unwrap();
    let mut fresh = tempfile::tempfile().unwrap();
    let writes = [(17, &[9; 37][..]), ((3 * batch + 19) as u64, &[11; 29][..])];
    let zeros = [(batch as u64, (3 * batch) as u64)];
    bald_output_clone::rewrite_with_zeros(&fresh, &source, &writes, original.len() as u64, &zeros)
        .unwrap();
    let mut actual = Vec::new();
    fresh.read_to_end(&mut actual).unwrap();
    for &(at, bytes) in &writes {
        original[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
    }
    assert!(actual == original);
    for bad in [
        vec![(2, 1)],
        vec![(0, u64::MAX)],
        vec![(100, 200), (50, 60)],
    ] {
        assert!(
            bald_output_clone::rewrite_with_zeros(
                &fresh,
                &source,
                &[],
                original.len() as u64,
                &bad
            )
            .is_err()
        );
        fresh.rewind().unwrap();
        actual.clear();
        fresh.read_to_end(&mut actual).unwrap();
        assert!(actual == original);
    }
}
