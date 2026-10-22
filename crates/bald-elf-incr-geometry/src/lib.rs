//! Name-independent identities of the contribution placements native proofs keep.
pub mod groups;
use bald_input_cache_fingerprint::decode_patch_blob;
use bald_input_cache_patch::PatchFile;
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_input_types::{CacheRecordId, SectionId};
use bald_relink_reuse::Key;
use rustc_hash::FxHashMap;

fn object(jobs: impl Iterator<Item = (usize, u64)>) -> [u8; 16] {
    let mut jobs: Vec<_> = jobs.collect();
    jobs.sort_unstable_by_key(|&(section, _)| section);
    let mut key = Key::with_capacity(32 + jobs.len() * 16);
    key.bytes(b"elf-endbr-placements-v1");
    for (section, offset) in jobs {
        key.word(section as u64);
        key.word(offset);
    }
    key.finish()
}
fn group(mut members: Vec<(&str, [u8; 16])>) -> [u8; 16] {
    members.sort_unstable();
    let mut key = Key::default();
    key.bytes(b"elf-endbr-member-placements-v1");
    for (name, geometry) in members {
        key.bytes(name.as_bytes());
        key.bytes(&geometry);
    }
    key.finish()
}
pub fn recorded<'a>(
    cache: CacheRecorder<'_>,
    records: &[Option<CacheRecordId>],
    members: impl Iterator<Item = &'a str>,
) -> Option<[u8; 16]> {
    let mut keys = Vec::with_capacity(records.len());
    for (record, member) in records.iter().zip(members) {
        let key = cache.with_record_jobs((*record)?, |jobs| {
            object(
                jobs.iter()
                    .map(|job| (job.section.index(), job.output_offset)),
            )
        })?;
        keys.push((member, key));
    }
    Some(group(keys))
}
pub struct Current {
    pub key: [u8; 16],
    pub members: FxHashMap<String, FxHashMap<SectionId, (u64, u64)>>,
    pub slots: FxHashMap<String, FxHashMap<SectionId, u64>>,
    pub hashes: FxHashMap<String, Vec<u64>>,
}
pub fn current(cache: CacheRead<'_>, path: &str, file: &PatchFile) -> Option<Current> {
    current_with_slots(cache, path, file, false)
}
pub fn current_with_slots(
    cache: CacheRead<'_>,
    path: &str,
    file: &PatchFile,
    collect_slots: bool,
) -> Option<Current> {
    let loaded = cache.loaded()?;
    let mut positions = FxHashMap::default();
    let mut hashes = FxHashMap::default();
    let mut slots = FxHashMap::default();
    if file.data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        let data = file.data.get(..usize::try_from(file.input_size).ok()?)?;
        let members = members(data)?;
        for name in members.keys() {
            let path = format!("{path}({name})");
            let Some(entry) = loaded.index.get(path.as_bytes()) else {
                continue;
            };
            let object = decode_patch_blob(entry.patch)?;
            if collect_slots {
                slots.insert((*name).to_owned(), padded_slots(&object));
            }
            hashes.insert((*name).to_owned(), object.sechash);
            positions.insert((*name).to_owned(), object.jobs);
        }
    } else {
        let object = decode_patch_blob(loaded.index.get(path.as_bytes())?.patch)?;
        if collect_slots {
            slots.insert(String::new(), padded_slots(&object));
        }
        hashes.insert(String::new(), object.sechash);
        positions.insert(String::new(), object.jobs);
    }
    let keys = positions
        .iter()
        .map(|(name, jobs)| {
            (
                name.as_str(),
                object(
                    jobs.iter()
                        .map(|(section, &(offset, _))| (section.index(), offset)),
                ),
            )
        })
        .collect();
    Some(Current {
        key: group(keys),
        members: positions,
        hashes,
        slots,
    })
}

pub fn members(data: &[u8]) -> Option<rustc_hash::FxHashMap<&str, &[u8]>> {
    data.strip_prefix(bald_ar::ARCHIVE_MAGIC)?;
    let (mut at, mut long) = (8, &[][..]);
    let mut found = rustc_hash::FxHashMap::default();
    while at < data.len() {
        let member = bald_ar::Header::at(data, at)
            .ok()?
            .regular_member(data, &mut long)?;
        if let Some(name) = member.name.filter(|name| !name.is_empty()) {
            let name = std::str::from_utf8(name).ok()?;
            if found.insert(name, member.data).is_some() {
                return None;
            }
        }
        at = member.next;
    }
    Some(found)
}

fn padded_slots(
    object: &bald_input_cache_fingerprint::PatchBlobView<'_>,
) -> FxHashMap<SectionId, u64> {
    object
        .jobs
        .iter()
        .filter(|&(section, _)| object.flags[section.index()] & (2 | 64) == 2)
        .map(|(&section, &(_, size))| (section, bald_input_types::incremental_slot_of(size)))
        .collect()
}
