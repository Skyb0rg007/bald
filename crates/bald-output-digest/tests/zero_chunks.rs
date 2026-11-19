//! Chunks known to hold zeros digest as the bytes would.

use bald_output_digest::{DIGEST_CHUNK, digest_partials, digest_partials_but};

#[test]
fn chunks_told_to_be_zeros_digest_as_their_bytes_do() {
    let mut data = vec![0u8; 4 * DIGEST_CHUNK + 4097];
    for (at, byte) in data.iter_mut().enumerate().take(DIGEST_CHUNK) {
        *byte = (at % 251) as u8;
    }
    data[3 * DIGEST_CHUNK + 5] = 7;
    let last = data.len() - 1;
    data[last] = 9;
    let whole = digest_partials(&data, 0, 5);
    assert_eq!(digest_partials_but(&data, &[1, 2]), whole);
    assert_eq!(digest_partials_but(&data, &[]), whole);
    // A short last chunk is read, whatever is said of it.
    data[last] = 0;
    assert_eq!(digest_partials_but(&data, &[1, 2, 4]), digest_partials(&data, 0, 5));
}
