use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use rayon::prelude::*;

const SHARD: usize = 1 << 20;

/// A zlib stream (RFC 1950) of `data` at deflate `level`.
pub fn zlib(data: &[u8], level: u8) -> Vec<u8> {
    let shards: Vec<&[u8]> = data.chunks(SHARD).collect();
    let last = shards.len().saturating_sub(1);
    let pieces: Vec<(Vec<u8>, u32)> = shards
        .par_iter()
        .enumerate()
        .map(|(i, shard)| {
            (
                raw_deflate(shard, level, i == last),
                adler2::adler32_slice(shard),
            )
        })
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
    let frames: Vec<Vec<u8>> = if data.is_empty() {
        vec![compress_frame(data)]
    } else {
        data.par_chunks(SHARD).map(compress_frame).collect()
    };
    frames.concat()
}

fn compress_frame(shard: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(shard, ruzstd::encoding::CompressionLevel::Fastest)
}

/// Raw deflate of one shard: a sync flush leaves it byte-aligned with no
/// final block, so the next shard's blocks may follow it directly.
fn raw_deflate(shard: &[u8], level: u8, finish: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(shard.len() / 2 + 64);
    raw_deflate_into(shard, level, finish, &mut out);
    out
}

fn raw_deflate_into(shard: &[u8], level: u8, finish: bool, out: &mut Vec<u8>) {
    let flags = create_comp_flags_from_zip_params(level.into(), -15, 0);
    let mut compressor = CompressorOxide::new(flags);
    let flush = if finish {
        TDEFLFlush::Finish
    } else {
        TDEFLFlush::Sync
    };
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
