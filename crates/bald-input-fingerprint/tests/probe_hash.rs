use bald_input_fingerprint::{ProbeHasher, WIDE, probe_hash};

// The public hash contract hashes wide inputs in 8 MiB pieces.
const PIECE: usize = 8 << 20;

#[test]
fn a_wide_input_is_told_from_one_that_differs_anywhere() {
    let mut bytes = vec![7u8; WIDE + 3 * PIECE + 5];
    let hash = probe_hash(&bytes);
    assert_eq!(hash, probe_hash(&bytes.clone()));
    for at in [0, PIECE - 1, PIECE, WIDE, bytes.len() - 1] {
        bytes[at] ^= 0x80;
        assert_ne!(probe_hash(&bytes), hash, "{at}");
        bytes[at] ^= 0x80;
    }
    // Nor is it one of the same pieces with another length.
    assert_ne!(probe_hash(&bytes[..bytes.len() - 1]), hash);
    assert_ne!(probe_hash(&bytes[..WIDE - 1]), probe_hash(&bytes[..WIDE]));
}

#[test]
fn pieces_hash_as_the_whole_does() {
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    for size in [1, 7, 4096, 65_536, 300_000] {
        let mut pieces = ProbeHasher::default();
        bytes.chunks(size).for_each(|piece| pieces.write(piece));
        assert_eq!(pieces.finish(), probe_hash(&bytes));
    }
    assert_eq!(ProbeHasher::default().finish(), probe_hash(&[]));
}
