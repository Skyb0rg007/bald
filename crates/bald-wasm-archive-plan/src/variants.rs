//! Retained closure variants indexed by the native members they actually read.
use bald_relink_reuse::{Key, Session};
use std::collections::BTreeMap;
use std::sync::Arc;

type Reads = Vec<Vec<usize>>;
pub type Retained = ([u8; 16], Arc<[u8]>);
fn variant(
    base: [u8; 16],
    reads: &[usize],
    mut fact: impl FnMut(usize) -> Option<[u8; 16]>,
) -> Option<[u8; 16]> {
    let mut key = Key::default();
    key.bytes(b"wasm-selected-native-v1");
    key.bytes(&base);
    key.word(reads.len() as u64);
    for &member in reads {
        key.word(member as u64);
        key.bytes(&fact(member)?);
    }
    Some(key.finish())
}
pub fn load(
    session: &Session,
    base: [u8; 16],
    fact: impl Fn(usize) -> Option<[u8; 16]>,
) -> Option<Retained> {
    let bytes = session.probe_plan("archive-closure", base)?;
    let variants: Reads = serde_json::from_slice(&bytes).ok()?;
    let mut current = BTreeMap::new();
    for reads in variants {
        let key = variant(base, &reads, |index| {
            *current.entry(index).or_insert_with(|| fact(index))
        });
        if let Some(key) = key
            && let Some(record) = session.probe(key)
        {
            // Keep the read-set index as well as the successful record. Older
            // variants remain independently sealed in the same bounded store.
            session.record(base, &bytes);
            return Some((key, record));
        }
    }
    None
}
pub fn record(
    session: &Session,
    base: [u8; 16],
    reads: Vec<usize>,
    bytes: &[u8],
    fact: impl Fn(usize) -> Option<[u8; 16]>,
) {
    let Some(key) = variant(base, &reads, fact) else {
        return;
    };
    session.record(key, bytes);
    let mut variants: Reads = session
        .probe(base)
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    variants.retain(|old| old != &reads);
    variants.insert(0, reads);
    if let Ok(index) = serde_json::to_vec(&variants) {
        session.record(base, &index);
    }
}
