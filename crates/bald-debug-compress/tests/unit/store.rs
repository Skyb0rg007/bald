use super::{pack, unpack};

fn noise(len: usize) -> Vec<u8> {
    let mut state = 719u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}
#[test]
fn literal_references_preserve_real_codec_outputs() {
    let data = noise((1 << 20) - 13);
    for encoded in [
        crate::zlib(&data, 0),
        crate::zlib(&data, 6),
        crate::zstd(&data),
    ] {
        let stored = pack(&data, &encoded).unwrap();
        assert!(
            stored.len() < data.len() / 8,
            "{} bytes retained",
            stored.len()
        );
        assert_eq!(unpack(&data, &stored, 1).unwrap(), encoded);
    }
}
#[test]
fn partially_matching_outputs_and_small_tails_preserve_every_byte() {
    for len in [0, 1, 15, 16, 1023, 1024, 4095, 4096, 65535, 65536, 65537] {
        let data = noise(len);
        for level in [0, 1, 6, 9] {
            let encoded = crate::zlib(&data, level);
            if let Some(stored) = pack(&data, &encoded) {
                assert_eq!(unpack(&data, &stored, 1).unwrap(), encoded);
            }
        }
        let mut encoded = b"prefix".to_vec();
        encoded.extend_from_slice(&data);
        if data.len() > 8192 {
            encoded[4096..8192].fill(0);
        }
        encoded.extend_from_slice(b"unrelated suffix, including bytes absent from input");
        if let Some(stored) = pack(&data, &encoded) {
            assert_eq!(unpack(&data, &stored, 1).unwrap(), encoded);
        }
    }
}
#[test]
fn malformed_references_cannot_escape_the_input_or_declared_result() {
    for stored in [
        vec![],
        vec![2],
        vec![1, 255, 255, 255, 255],
        vec![1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0],
        vec![1, 1, 0, 0, 0, 0, 2, 0, 0, 0, 7, 8],
        vec![1, 1, 0, 0, 0],
        vec![0],
    ] {
        assert!(unpack(&[7], &stored, 1).is_none(), "{stored:?}");
    }
}

#[test]
fn unhelpful_reference_encoding_leaves_the_original_stream_owned_by_the_caller() {
    assert!(pack(&noise(1 << 20), &vec![0; 1 << 20]).is_none());
    assert!(pack(&[1; 32], &[2; 40]).is_none());
}
