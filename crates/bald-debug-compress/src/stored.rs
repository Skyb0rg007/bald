// Match miniz_oxide's level-zero block boundaries, including a final empty
// block when the input is an exact multiple. No dictionary or Huffman state
// is needed for a DEFLATE stored block.
const BLOCK: usize = 31 * 1024 + 1;

pub(super) fn finished_size(len: usize) -> usize {
    len + (len / BLOCK + 1) * 5
}

pub(super) fn encode_into(data: &[u8], finish: bool, out: &mut Vec<u8>) {
    let (blocks, tail) = data.as_chunks::<BLOCK>();
    let headers = blocks.len() + usize::from(finish || !tail.is_empty()) + usize::from(!finish);
    out.reserve(data.len() + headers * 5);
    for block in blocks {
        write_block(block, false, out);
    }
    if finish || !tail.is_empty() {
        write_block(tail, finish, out);
    }
    if !finish {
        // Sync flush: an empty non-final stored block at a byte boundary.
        write_block(&[], false, out);
    }
}

fn write_block(data: &[u8], last: bool, out: &mut Vec<u8>) {
    debug_assert!(data.len() <= BLOCK);
    let len = data.len() as u16;
    let bytes = len.to_le_bytes();
    let inverse = (!len).to_le_bytes();
    out.extend_from_slice(&[u8::from(last), bytes[0], bytes[1], inverse[0], inverse[1]]);
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::encode_into;
    use miniz_oxide::deflate::core::{
        CompressorOxide, TDEFLFlush, compress_to_output, create_comp_flags_from_zip_params,
    };

    #[test]
    fn stored_bytes_and_flush_markers_match_miniz_with_existing_prefixes() {
        for len in [
            0, 1, 31744, 31745, 31746, 63489, 63490, 63491, 65535, 65536, 1048575, 1048576, 1048577,
        ] {
            let mut state = 0x123456789abcdef0u64;
            let data: Vec<_> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            for finish in [false, true] {
                let mut actual = b"prefix\0".to_vec();
                let mut expected = actual.clone();
                let flags = create_comp_flags_from_zip_params(0, -15, 0);
                let mut compressor = CompressorOxide::new(flags);
                let flush = if finish {
                    TDEFLFlush::Finish
                } else {
                    TDEFLFlush::Sync
                };
                let (_, consumed) = compress_to_output(&mut compressor, &data, flush, |bytes| {
                    expected.extend_from_slice(bytes);
                    true
                });
                assert_eq!(consumed, len);
                encode_into(&data, finish, &mut actual);
                assert_eq!(actual, expected, "len={len}, finish={finish}");
                assert!(actual.capacity() <= expected.capacity());
            }
        }
    }
}
