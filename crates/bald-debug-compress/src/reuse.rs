//! Content-proven compression shards, independent of ELF addresses and headers.
use bald_input_cache_state::CacheRead;
use bald_relink_reuse::{Key, Session};
use rayon::prelude::*;
use std::sync::Arc;

pub struct Cache {
    session: Option<Arc<Session>>,
    stats: bool,
}
impl Cache {
    /// Enable by the caller's incremental option, independent of raw patch slots.
    /// Every key proves the complete transformed bytes and codec parameters.
    pub fn new(cache: CacheRead<'_>, stats: bool, kind: &str, enabled: bool) -> Self {
        Self {
            session: enabled.then(|| Session::open_proven(cache, kind)).flatten(),
            stats,
        }
    }
    pub fn disabled() -> Self {
        Self {
            session: None,
            stats: false,
        }
    }
    pub fn zlib(&self, data: &[u8], level: u8) -> Vec<u8> {
        let Some(session) = &self.session else {
            return super::zlib(data, level);
        };
        let shards = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(super::SHARD).collect()
        };
        let pieces: Vec<Arc<[u8]>> = shards
            .par_iter()
            .enumerate()
            .map(|(i, shard)| {
                let finish = i + 1 == shards.len();
                let mut key = Key::default();
                key.bytes(b"zlib-shard-v1");
                key.word(u64::from(level));
                key.word(u64::from(finish));
                key.bytes(shard);
                Self::piece(session, key.finish(), 5, || {
                    let mut bytes = adler2::adler32_slice(shard).to_le_bytes().to_vec();
                    bytes.extend_from_slice(&super::raw_deflate(shard, level, finish));
                    bytes
                })
            })
            .collect();
        let mut out = Vec::with_capacity(pieces.iter().map(|p| p.len() - 4).sum::<usize>() + 6);
        out.extend_from_slice(&super::zlib_header(level));
        let mut adler = 1;
        for (piece, shard) in pieces.iter().zip(shards) {
            let checksum = u32::from_le_bytes(piece[..4].try_into().unwrap());
            out.extend_from_slice(&piece[4..]);
            adler = super::adler32_combine(adler, checksum, shard.len());
        }
        out.extend_from_slice(&adler.to_be_bytes());
        out
    }
    pub fn zstd(&self, data: &[u8]) -> Vec<u8> {
        let Some(session) = &self.session else {
            return super::zstd(data);
        };
        let shards = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(super::SHARD).collect()
        };
        let frames: Vec<Arc<[u8]>> = shards
            .par_iter()
            .map(|shard| {
                let mut key = Key::default();
                key.bytes(b"zstd-shard-v1");
                key.bytes(shard);
                Self::piece(session, key.finish(), 1, || super::compress_frame(shard))
            })
            .collect();
        let mut out = Vec::with_capacity(frames.iter().map(|f| f.len()).sum());
        for frame in frames {
            out.extend_from_slice(&frame);
        }
        out
    }
    fn piece(
        session: &Session,
        key: [u8; 16],
        minimum: usize,
        build: impl FnOnce() -> Vec<u8>,
    ) -> Arc<[u8]> {
        if let Some(bytes) = session
            .probe_plan("compression", key)
            .filter(|b| b.len() >= minimum)
        {
            session.accept_plan("compression", key, bytes.clone());
            return bytes;
        }
        let bytes: Arc<[u8]> = Arc::from(build());
        session.record_shared(key, bytes.clone());
        bytes
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(session) = &self.session {
            session.save_current();
            if self.stats {
                session.report_plans();
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/reuse.rs"]
mod tests;
