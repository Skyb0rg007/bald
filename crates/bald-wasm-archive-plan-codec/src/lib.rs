//! Owned cache records and JSON codecs for retained Wasm archive plans.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
pub enum Source {
    Eager(usize),
    Member(usize),
    Generated(usize, usize),
}
#[derive(Serialize, Deserialize)]
pub struct ObjectState {
    pub source: Source,
    pub code: Vec<bool>,
    pub data: Vec<bool>,
    pub globals: Vec<bool>,
    pub tags: Vec<bool>,
}
#[derive(Serialize, Deserialize)]
pub struct Record {
    pub rounds: Vec<bald_wasm_lto::replay::Round>,
    pub generated: Vec<Vec<[u8; 16]>>,
    pub objects: Vec<ObjectState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<(usize, Vec<bool>)>,
    pub active: Vec<bool>,
    pub definitions: Vec<(String, (usize, usize))>,
    pub variants: BTreeMap<String, bald_wasm_variants::variants::Resolution>,
    pub warnings: Vec<String>,
    pub rows: Vec<(String, String, String)>,
    pub roots: Vec<String>,
    pub wrapped: Vec<String>,
    pub stubs: BTreeMap<String, Vec<String>>,
}

// Keep JSON monomorphizations here, outside the late archive-resolution crate.
#[inline(never)]
pub fn decode(bytes: &[u8]) -> Option<Record> {
    serde_json::from_slice(bytes).ok()
}

#[inline(never)]
pub fn encode(record: &Record) -> Option<Vec<u8>> {
    serde_json::to_vec(record).ok()
}

#[inline(never)]
pub fn decode_reads(bytes: &[u8]) -> Option<Vec<Vec<usize>>> {
    serde_json::from_slice(bytes).ok()
}

#[inline(never)]
pub fn encode_reads(reads: &[Vec<usize>]) -> Option<Vec<u8>> {
    serde_json::to_vec(reads).ok()
}
