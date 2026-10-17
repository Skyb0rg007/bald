//! Content-proven compression shards, independent of ELF addresses and headers.
use bald_input_cache_state::CacheRead;
use bald_relink_reuse::{Key, Session};
use rayon::prelude::*;
use std::sync::{Arc, OnceLock};

enum Piece {
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}
impl std::ops::Deref for Piece {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Shared(bytes) => bytes,
        }
    }
}

pub struct Cache<'link> {
    configuration: Option<(CacheRead<'link>, &'static str)>,
    session: OnceLock<Option<Arc<Session>>>,
    minimum: usize,
    stats: bool,
}
impl<'link> Cache<'link> {
    /// Enable by the caller's incremental option, independent of raw patch slots.
    /// Every key proves the complete transformed bytes and codec parameters.
    pub fn new(cache: CacheRead<'link>, stats: bool, kind: &'static str, enabled: bool) -> Self {
        Self {
            configuration: enabled.then_some((cache, kind)),
            session: OnceLock::new(),
            minimum: 8192,
            stats,
        }
    }
    pub fn disabled() -> Self {
        Self {
            configuration: None,
            session: OnceLock::new(),
            minimum: 8192,
            stats: false,
        }
    }
    fn for_data(&self, data: &[u8]) -> Option<&Arc<Session>> {
        // At this size, recompression is cheaper than persistent cache I/O.
        if data.len() < self.minimum {
            return None;
        }
        self.session
            .get_or_init(|| {
                self.configuration
                    .and_then(|(cache, kind)| Session::open_proven(cache, kind))
            })
            .as_ref()
    }
    pub fn zlib(&self, data: &[u8], level: u8) -> Vec<u8> {
        let Some(session) = self.for_data(data) else {
            return super::zlib(data, level);
        };
        Self::cached_zlib(data, level, session)
    }
    #[inline(never)]
    fn cached_zlib(data: &[u8], level: u8, session: &Session) -> Vec<u8> {
        let shards = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(super::SHARD).collect()
        };
        let pieces: Vec<Piece> = shards
            .par_iter()
            .enumerate()
            .map(|(i, shard)| {
                let finish = i + 1 == shards.len();
                let mut key = Key::default();
                key.bytes(b"zlib-shard-v3");
                key.word(u64::from(level));
                key.word(u64::from(finish));
                key.bytes(shard);
                Self::piece(session, key.finish(), shard, 5, || {
                    let mut bytes = Vec::with_capacity(shard.len() / 2 + 68);
                    bytes.extend_from_slice(&adler2::adler32_slice(shard).to_le_bytes());
                    super::raw_deflate_into(shard, level, finish, &mut bytes);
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
        let Some(session) = self.for_data(data) else {
            return super::zstd(data);
        };
        Self::cached_zstd(data, session)
    }
    #[inline(never)]
    fn cached_zstd(data: &[u8], session: &Session) -> Vec<u8> {
        let shards = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(super::SHARD).collect()
        };
        if !session.warm {
            // Keep cold compression's allocation and instruction stream intact;
            // derive and publish cache records only after all frames are encoded.
            let frames: Vec<Vec<u8>> = shards
                .par_iter()
                .map(|shard| super::compress_frame(shard))
                .collect();
            let out = frames.concat();
            frames
                .into_par_iter()
                .zip(shards)
                .for_each(|(frame, shard)| {
                    Self::piece(session, Self::zstd_key(shard), shard, 1, || frame);
                });
            return out;
        }
        let frames: Vec<Piece> = shards
            .par_iter()
            .map(|shard| {
                Self::piece(session, Self::zstd_key(shard), shard, 1, || {
                    super::compress_frame(shard)
                })
            })
            .collect();
        let mut out = Vec::with_capacity(frames.iter().map(|f| f.len()).sum());
        for frame in frames {
            out.extend_from_slice(&frame);
        }
        out
    }
    fn zstd_key(shard: &[u8]) -> [u8; 16] {
        let mut key = Key::default();
        key.bytes(b"zstd-shard-v3");
        key.bytes(shard);
        key.finish()
    }
    fn reference_key(key: [u8; 16]) -> [u8; 16] {
        let mut reference = Key::with_capacity(64);
        reference.bytes(b"compression-input-references-v1");
        reference.bytes(&key);
        reference.finish()
    }
    fn piece(
        session: &Session,
        key: [u8; 16],
        source: &[u8],
        minimum: usize,
        build: impl FnOnce() -> Vec<u8>,
    ) -> Piece {
        if let Some(bytes) = session.probe_plan("compression", key).filter(|bytes| {
            bytes.len() >= minimum
                && bytes.len() <= source.len().saturating_mul(2).saturating_add(4096)
        }) {
            session.accept_plan("compression", key, bytes.clone());
            return Piece::Shared(bytes);
        }
        let reference = session.warm.then(|| Self::reference_key(key));
        if let Some(reference) = reference
            && let Some(stored) = session.retained(reference)
            && let Some(bytes) = super::store::unpack(source, &stored, minimum)
        {
            session.accept_plan("compression", reference, stored);
            return Piece::Owned(bytes);
        }
        let bytes = build();
        if let Some(stored) = super::store::pack(source, &bytes) {
            let reference = reference.unwrap_or_else(|| Self::reference_key(key));
            session.record_shared(reference, Arc::from(stored));
            Piece::Owned(bytes)
        } else {
            let bytes: Arc<[u8]> = Arc::from(bytes);
            session.record_shared(key, bytes.clone());
            Piece::Shared(bytes)
        }
    }
}
impl Drop for Cache<'_> {
    fn drop(&mut self) {
        if let Some(Some(session)) = self.session.get() {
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
