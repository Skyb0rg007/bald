//! Frozen serializer from main 38e56530f for complete byte comparisons.
use bald_cache_codec::{write_blob as blob, write_usize as put};
use bald_codeview_types::Space;
use bald_pdb_incremental_state::state::State;

pub fn serialize_state(raw: &[u8], s: &State<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    blob(&mut out, raw);
    blob(&mut out, &s.names);
    for n in s.before.into_iter().chain(s.after).chain(s.total) {
        put(&mut out, n);
    }
    put(&mut out, s.map.records.len());
    for (index, owned) in s.map.records.iter().zip(&s.owned) {
        put(&mut out, usize::from(index.space == Space::Id));
        put(&mut out, index.value as usize);
        put(&mut out, usize::from(*owned));
    }
    put(&mut out, usize::from(s.can_change_types));
    let mut history = Vec::new();
    if let Some(h) = &s.history {
        blob(&mut history, &h.base);
        for values in &h.mapping {
            put(&mut history, values.len());
            for v in values {
                history.extend_from_slice(&v.to_le_bytes());
            }
        }
    }
    blob(&mut out, &history);
    out
}
