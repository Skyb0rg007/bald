//! Exact-byte fast hits and independent variants for selected native reads.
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
    let mut key = Key::with_capacity(64 + reads.len().saturating_mul(32));
    key.bytes(b"wasm-selected-native-v2");
    key.bytes(&base);
    key.word(reads.len() as u64);
    for &member in reads {
        key.word(member as u64);
        key.bytes(&fact(member)?);
    }
    Some(key.finish())
}
fn value(session: &Session, alias: &[u8]) -> Option<Retained> {
    let key = alias.try_into().ok()?;
    Some((key, session.retained(key)?))
}
pub fn exact(session: &Session, key: [u8; 16]) -> Option<Retained> {
    value(session, &session.probe_plan("archive-closure", key)?)
}
pub fn load(
    session: &Session,
    base: [u8; 16],
    fact: impl Fn(usize) -> Option<[u8; 16]>,
) -> Option<Retained> {
    let variants: Reads = serde_json::from_slice(&session.retained(base)?).ok()?;
    let mut current = BTreeMap::new();
    for reads in variants {
        let key = variant(base, &reads, |index| {
            *current.entry(index).or_insert_with(|| fact(index))
        });
        if let Some(key) = key
            && let Some(alias) = session.retained(key)
            && let Some(record) = value(session, &alias)
        {
            return Some(record);
        }
    }
    None
}
pub fn remember(session: &Session, alias: [u8; 16], key: [u8; 16]) {
    session.record(alias, &key);
}
pub fn record(
    session: &Session,
    base: [u8; 16],
    reads: Vec<usize>,
    bytes: &[u8],
    fact: impl Fn(usize) -> Option<[u8; 16]>,
) -> [u8; 16] {
    // Store each result once. Exact and semantic keys retain only references,
    // so a large closure does not consume its payload budget twice.
    let mut data = Key::with_capacity(64);
    data.bytes(b"wasm-closure-value-v1");
    data.bytes(bytes);
    let data = data.finish();
    session.record(data, bytes);
    if let Some(key) = variant(base, &reads, fact) {
        remember(session, key, data);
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
    data
}
