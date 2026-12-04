//! Parallel, deterministic compression for `--compress-debug-sections`.
//!
//! Sections are cut into fixed 256 KiB shards and each shard is compressed
//! on its own worker, as lld and Mold do with 1 MiB shards. Fixed boundaries
//! keep the output identical from run to run and at any thread count.
//!
//! - zlib: each shard is raw deflate ending in a sync flush (the last one
//!   finishes the stream), so the shards concatenate into one deflate
//!   stream inside one zlib header; the Adler-32 trailer combines the
//!   shards' checksums.
//! - zstd: each shard is an independent frame; a zstd stream may be any
//!   sequence of frames.

pub mod reuse;
mod store;
mod stored;

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use rayon::prelude::*;

/// lld and Mold use 1 MiB. A quarter of that compresses as fast and as small
/// (the deflate window is 32 KiB), and a section of a few megabytes then
/// still spreads over several workers.
const SHARD: usize = 256 << 10;

/// The zlib level a link compresses at: ld.lld's `Z_BEST_SPEED`, or GNU ld's
/// zlib default.
pub fn zlib_level(lld: bool) -> u8 {
    if lld { 1 } else { 6 }
}

/// A zlib stream (RFC 1950) of `data` at deflate `level`.
pub fn zlib(data: &[u8], level: u8) -> Vec<u8> {
    if level == 0 && data.len() <= SHARD {
        // One final stored shard needs neither worker dispatch nor a second buffer.
        let mut out = Vec::with_capacity(stored::finished_size(data.len()) + 6);
        out.extend_from_slice(&zlib_header(level));
        raw_deflate_into(data, level, true, &mut out);
        out.extend_from_slice(&adler2::adler32_slice(data).to_be_bytes());
        return out;
    }
    let shards: Vec<&[u8]> = data.chunks(SHARD).collect();
    let last = shards.len().saturating_sub(1);
    let pieces: Vec<(Vec<u8>, u32)> = shards
        .par_iter()
        .enumerate()
        .map(|(i, shard)| (raw_deflate(shard, level, i == last), adler2::adler32_slice(shard)))
        .collect();
    let mut out = Vec::with_capacity(pieces.iter().map(|(p, _)| p.len()).sum::<usize>() + 6);
    out.extend_from_slice(&zlib_header(level));
    if pieces.is_empty() {
        out.extend_from_slice(&raw_deflate(&[], level, true));
    }
    let mut adler = 1u32;
    for ((piece, shard_adler), shard) in pieces.iter().zip(&shards) {
        out.extend_from_slice(piece);
        adler = adler32_combine(adler, *shard_adler, shard.len());
    }
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

/// A zstd stream of `data`: one frame per shard, at ruzstd's fastest level.
pub fn zstd(data: &[u8]) -> Vec<u8> {
    // A single frame already owns the final stream. Return its allocation
    // directly instead of scheduling shards and copying it through concat.
    if data.len() <= SHARD {
        let mut frame = compress_frame(data);
        // Match concat's exact retained capacity without a second buffer.
        frame.shrink_to_fit();
        return frame;
    }
    let frames: Vec<Vec<u8>> = data.par_chunks(SHARD).map(compress_frame).collect();
    frames.concat()
}

fn compress_frame(shard: &[u8]) -> Vec<u8> {
    if shard.is_empty() {
        // The encoder's empty frame, including its content checksum. Avoid
        // initializing a full compressor when there are no input bytes.
        return vec![40, 181, 47, 253, 4, 56, 1, 0, 0, 153, 233, 216, 81];
    }
    ruzstd::encoding::compress_to_vec(shard, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Raw deflate of one shard: a sync flush leaves it byte-aligned with no
/// final block, so the next shard's blocks may follow it directly.
fn raw_deflate(shard: &[u8], level: u8, finish: bool) -> Vec<u8> {
    if shard.is_empty() && finish && level != 0 {
        // Final fixed-Huffman block containing only end-of-block (256),
        // padded to the next byte. Match miniz without initializing its
        // dictionary/Huffman state for an empty stream.
        return vec![3, 0];
    }
    let mut out = Vec::with_capacity(shard.len() / 2 + 64);
    raw_deflate_into(shard, level, finish, &mut out);
    out
}

fn raw_deflate_into(shard: &[u8], level: u8, finish: bool, out: &mut Vec<u8>) {
    if level == 0 {
        stored::encode_into(shard, finish, out);
        return;
    }
    let flags = create_comp_flags_from_zip_params(level.into(), -15, 0);
    let mut compressor = CompressorOxide::new(flags);
    let flush = if finish { TDEFLFlush::Finish } else { TDEFLFlush::Sync };
    let (status, consumed) = compress_to_output(&mut compressor, shard, flush, |bytes| {
        out.extend_from_slice(bytes);
        true
    });
    debug_assert_eq!(consumed, shard.len());
    debug_assert!(matches!(status, TDEFLStatus::Okay | TDEFLStatus::Done));
}

/// CMF 0x78 (deflate, 32 KiB window) and an FLG whose FLEVEL matches zlib's
/// mapping of `level`, padded so the pair is a multiple of 31.
fn zlib_header(level: u8) -> [u8; 2] {
    let flevel: u16 = match level {
        0 | 1 => 0,
        2..=5 => 1,
        6 => 2,
        _ => 3,
    };
    let cmf = 0x78u16;
    let flg = flevel << 6;
    let flg = flg + (31 - (cmf << 8 | flg) % 31) % 31;
    [cmf as u8, flg as u8]
}

/// zlib's `adler32_combine`: the checksum of A followed by B from the
/// checksums of A and B and B's length.
fn adler32_combine(first: u32, second: u32, second_len: usize) -> u32 {
    const BASE: u64 = 65521;
    let rem = second_len as u64 % BASE;
    let mut sum1 = u64::from(first & 0xffff);
    let mut sum2 = rem * sum1 % BASE;
    sum1 += u64::from(second & 0xffff) + BASE - 1;
    sum2 += u64::from(first >> 16) + u64::from(second >> 16) + BASE - rem;
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum2 >= BASE << 1 {
        sum2 -= BASE << 1;
    }
    if sum2 >= BASE {
        sum2 -= BASE;
    }
    (sum1 | sum2 << 16) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(len: usize) -> Vec<u8> {
        // Compressible but not trivial: repeated words with a counter.
        let mut out = Vec::with_capacity(len);
        let mut i = 0u32;
        while out.len() < len {
            out.extend_from_slice(format!("debug_info entry {} ", i % 977).as_bytes());
            i += 1;
        }
        out.truncate(len);
        out
    }

    #[test]
    fn zlib_round_trips_across_shards() {
        for len in [0, 1, 1000, SHARD, SHARD + 1, 3 * SHARD + 12345] {
            let data = sample(len);
            let stream = zlib(&data, 6);
            assert_eq!(&stream[..2], &[0x78, 0x9c]);
            let decoded =
                miniz_oxide::inflate::decompress_to_vec_zlib(&stream).unwrap_or_else(|e| panic!("len {len}: {e:?}"));
            assert_eq!(decoded, data, "len {len}");
        }
    }

    #[test]
    fn zstd_round_trips_across_frames() {
        use std::io::Read as _;
        for len in [0, 1, 1000, SHARD - 1, SHARD, SHARD + 1, 2 * SHARD + 7] {
            let data = sample(len);
            let stream = zstd(&data);
            let expected = if data.is_empty() {
                compress_frame(&data)
            } else {
                data.chunks(SHARD).map(compress_frame).collect::<Vec<_>>().concat()
            };
            assert_eq!(stream, expected, "len {len}");
            let mut source = &stream[..];
            let mut decoded = Vec::new();
            while !source.is_empty() {
                let mut frame = ruzstd::decoding::StreamingDecoder::new(&mut source).unwrap();
                frame.read_to_end(&mut decoded).unwrap();
            }
            assert_eq!(decoded, data, "len {len}");
        }
    }

    #[test]
    fn adler_combine_matches_whole_checksum() {
        let data = sample(3 * SHARD + 99);
        let (a, b) = data.split_at(SHARD + 5);
        let combined = adler32_combine(adler2::adler32_slice(a), adler2::adler32_slice(b), b.len());
        assert_eq!(combined, adler2::adler32_slice(&data));
    }

    #[test]
    fn output_is_deterministic() {
        let data = sample(2 * SHARD + 3);
        assert_eq!(zlib(&data, 6), zlib(&data, 6));
        assert_eq!(zstd(&data), zstd(&data));
    }
}
