//! Process-independent identities for cache recordings and committed updates. Output bytes
//! can remain identical while the source bindings or transformation proofs change.
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);

pub fn fresh() -> [u8; 16] {
    let random = RandomState::new();
    let counter = NEXT.fetch_add(1, Ordering::Relaxed);
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut out = [0; 16];
    for (i, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = random
            .hash_one((std::process::id(), counter, time, i))
            .to_le_bytes();
    }
    if out == [0; 16] {
        out[0] = 1;
    }
    out
}
