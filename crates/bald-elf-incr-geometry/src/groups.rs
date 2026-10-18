//! Full-link source ownership shared by code transformation proof records.
use bald_input_cache_state::CacheRecorder;
use bald_input_types::CacheRecordId;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

pub struct Source<'a, T> {
    pub path: String,
    pub member: String,
    pub data: &'a [u8],
    pub record: Option<CacheRecordId>,
    pub payload: T,
}
pub struct Group<T> {
    pub placement: [u8; 16],
    pub content_hash: u64,
    pub members: Vec<(String, T)>,
}
struct Pending<T> {
    members: Vec<(String, T)>,
    records: Vec<Option<CacheRecordId>>,
}
pub fn record<T>(
    cache: CacheRecorder<'_>,
    sources: Vec<Source<'_, T>>,
    mut emit: impl FnMut(Group<T>),
) {
    cache.read().with_recorded_inputs(|notes| {
        let by_path: FxHashMap<_, _> = notes
            .iter()
            .map(|note| (note.path.as_str(), note))
            .collect();
        let mut by_data = None;
        let mut groups: BTreeMap<&str, Pending<T>> = BTreeMap::new();
        for source in sources {
            let note = by_path
                .get(source.path.as_str())
                .copied()
                .filter(|note| !note.data.starts_with(bald_ar::THIN_MAGIC))
                .or_else(|| {
                    let by_data = by_data.get_or_insert_with(|| {
                        notes
                            .iter()
                            .map(|note| ((note.data.as_ptr() as usize, note.data.len()), note))
                            .collect::<FxHashMap<_, _>>()
                    });
                    by_data
                        .get(&(source.data.as_ptr() as usize, source.data.len()))
                        .copied()
                });
            let Some(note) = note else { continue };
            let member = if note.path == source.path {
                source.member
            } else {
                String::new()
            };
            let group = groups.entry(note.path.as_str()).or_insert_with(|| Pending {
                members: Vec::new(),
                records: Vec::new(),
            });
            group.members.push((member, source.payload));
            group.records.push(source.record);
        }
        for (path, group) in groups {
            let Some(note) = by_path.get(path) else {
                continue;
            };
            let hash = note
                .content_hash
                .unwrap_or_else(|| bald_input_fingerprint::probe_hash(note.data));
            if let Some(placement) = crate::recorded(
                cache,
                &group.records,
                group.members.iter().map(|(name, _)| name.as_str()),
            ) {
                emit(Group {
                    placement,
                    content_hash: hash,
                    members: group.members,
                });
            }
        }
    });
}
