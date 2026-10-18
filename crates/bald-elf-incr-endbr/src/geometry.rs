//! Name-independent identities of the contribution placements native proofs keep.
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
pub fn recorded(
    cache: CacheRecorder<'_>,
    records: &[Option<CacheRecordId>],
    members: &[super::codec::Member],
) -> Option<[u8; 16]> {
    let mut keys = Vec::with_capacity(records.len());
    for (record, member) in records.iter().zip(members) {
        let key = cache.with_record_jobs((*record)?, |jobs| {
            object(
                jobs.iter()
                    .map(|job| (job.section.index(), job.output_offset)),
            )
        })?;
        keys.push((member.name.as_str(), key));
    }
    Some(group(keys))
}
pub struct Current {
    pub key: [u8; 16],
    pub members: FxHashMap<String, FxHashMap<SectionId, (u64, u64)>>,
}
pub fn current(cache: CacheRead<'_>, path: &str, file: &PatchFile) -> Option<Current> {
    let loaded = cache.loaded()?;
    let mut positions = FxHashMap::default();
    if file.data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        let data = file.data.get(..usize::try_from(file.input_size).ok()?)?;
        let members = super::source::members(data)?;
        for name in members.keys() {
            let path = format!("{path}({name})");
            let Some(entry) = loaded.index.get(path.as_bytes()) else {
                continue;
            };
            positions.insert((*name).to_owned(), decode_patch_blob(entry.patch)?.jobs);
        }
    } else {
        positions.insert(
            String::new(),
            decode_patch_blob(loaded.index.get(path.as_bytes())?.patch)?.jobs,
        );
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
    })
}
