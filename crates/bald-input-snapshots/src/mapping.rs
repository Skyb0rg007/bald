//! Sharding and identities for mappings shared within one invocation.
use std::hash::{BuildHasher as _, BuildHasherDefault};
use std::sync::{Arc, Mutex};

pub type Key = (u64, u64, u64, i64, i64, i64, i64);
pub type Shared<'a> = Arc<Mutex<Option<&'a [u8]>>>;
pub const SHARDS: usize = 64;

pub fn index(key: &impl std::hash::Hash) -> usize {
    BuildHasherDefault::<rustc_hash::FxHasher>::default().hash_one(key) as usize % SHARDS
}

#[cfg(target_os = "linux")]
pub fn key(meta: &std::fs::Metadata) -> Key {
    use std::os::unix::fs::MetadataExt as _;
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}
