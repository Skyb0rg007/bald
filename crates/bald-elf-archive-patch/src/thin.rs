//! A thin member keeps the identity of its separately read source file.
use bald_input_cache_state::CacheRecorder;
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;
use rayon::prelude::{IntoParallelRefIterator as _, ParallelIterator as _};
use rustc_hash::{FxHashMap, FxHashSet};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub path: &'a str,
    pub size: u64,
    pub time: NoteTime,
}

pub(super) struct Sources<'a> {
    data: FxHashMap<(usize, usize), Identity<'a>>,
    paths: std::sync::OnceLock<Box<Paths<'a>>>,
}
struct Paths<'a> {
    sources: FxHashMap<&'a str, Option<Identity<'a>>>,
    archives: FxHashSet<&'a str>,
}
fn path_identities<'a>(identities: impl Iterator<Item = Identity<'a>>) -> FxHashMap<&'a str, Option<Identity<'a>>> {
    let mut paths = FxHashMap::default();
    for identity in identities {
        // Independent mappings cannot identify which normalized image was
        // parsed. Preserve ambiguity even when their timestamps agree.
        paths.entry(identity.path).and_modify(|old| *old = None).or_insert(Some(identity));
    }
    paths
}
impl<'a> Sources<'a> {
    #[inline]
    pub(super) fn get(
        &self,
        file: &bald_input_types::ObjectFile<'a>,
        cache: CacheRecorder<'a>,
        storage: &'a LinkStorage,
    ) -> Option<Identity<'a>> {
        if let Some(identity) = self.data.get(&(file.data.as_ptr() as usize, file.data.len())) {
            return Some(*identity);
        }
        if !file.elf32 && !file.big_endian {
            return None;
        }
        self.transcoded(file, cache, storage)
    }
    #[inline(never)]
    fn transcoded(
        &self,
        file: &bald_input_types::ObjectFile<'a>,
        cache: CacheRecorder<'a>,
        storage: &'a LinkStorage,
    ) -> Option<Identity<'a>> {
        // ELF's archive parser joins a thin member's name to the directory
        // it was opened from. Origin preserves that exact archive/member
        // split even when names contain parentheses. Transcoding replaces the
        // raw mapping, so its address cannot identify the backing note.
        let paths = self.paths.get_or_init(|| {
            Box::new(Paths {
                sources: path_identities(self.data.values().copied()),
                archives: cache.read().with_recorded_inputs(|notes| {
                    notes
                        .iter()
                        .filter(|note| note.data.starts_with(bald_ar::THIN_MAGIC))
                        .map(|note| storage.retain(note.path.clone()).as_str())
                        .collect()
                }),
            })
        });
        let (archive, member) = file.origin.file_names(file.name);
        if !paths.archives.contains(archive) {
            return None;
        }
        paths.sources.get(member?).copied().flatten()
    }
}

/// `loose` asks for them where no archive is thin: an object the link
/// loaded when asked for (`--start-lib`) is told the same way.
pub(super) fn sources<'a>(cache: CacheRecorder<'a>, storage: &'a LinkStorage, loose: bool) -> Sources<'a> {
    let data = cache.read().with_recorded_inputs(|notes| {
        if !loose && !notes.iter().any(|note| note.data.starts_with(bald_ar::THIN_MAGIC)) {
            return FxHashMap::default();
        }
        // Each path is copied into the link's storage on a worker; the
        // table is then filled at its final size.
        let identities: Vec<_> = notes
            .par_iter()
            .filter(|note| note.data.starts_with(b"\x7fELF"))
            .map(|note| {
                let path = storage.retain(note.path.clone()).as_str();
                (
                    (note.data.as_ptr() as usize, note.data.len()),
                    Identity {
                        path,
                        size: note.size,
                        time: NoteTime {
                            stamp: if note.racy { !note.time.stamp } else { note.time.stamp },
                            ..note.time
                        },
                    },
                )
            })
            .collect();
        let mut data = FxHashMap::with_capacity_and_hasher(identities.len(), rustc_hash::FxBuildHasher);
        data.extend(identities);
        data
    });
    Sources { data, paths: std::sync::OnceLock::new() }
}

/// Thin members have external bodies. Only ordered names affect expansion;
/// member size fields and the unused symbol index may follow external edits.
pub(super) fn blob(data: &[u8]) -> Option<Vec<u8>> {
    data.strip_prefix(bald_ar::THIN_MAGIC)?;
    let mut at = 8;
    let mut long = &[][..];
    let mut names = Vec::new();
    while at < data.len() {
        let h = bald_ar::Header::at(data, at).ok()?;
        let size = bald_ar::decimal_field(h.size_field())?;
        let field = h.name_field();
        if field.starts_with(b"//") {
            long = bald_ar::member_body(data, h.body_start(), size)?;
            at = bald_ar::next_member(h.body_start(), size)?;
        } else if field.starts_with(b"/ ") || field.starts_with(b"/SYM64/") {
            bald_ar::member_body(data, h.body_start(), size)?;
            at = bald_ar::next_member(h.body_start(), size)?;
        } else {
            let name = bald_ar::gnu_member_name(field, long)?;
            if name.is_empty() || name.contains(&0) {
                return None;
            }
            names.extend_from_slice(&(name.len() as u64).to_le_bytes());
            names.extend_from_slice(name);
            at = h.body_start();
        }
    }
    let mut bytes = b"BELFTH\0\x01".to_vec();
    bytes.extend_from_slice(&bald_input_fingerprint::probe_hash(&names).to_le_bytes());
    Some(bytes)
}
pub(super) fn build(
    loaded: &bald_input_cache_format::Loaded<'_>,
    c: &bald_input_cache_patch::PatchCandidate<'_>,
    data: bald_input_patch_bytes::InputBytes,
    hash: u64,
    time: Option<NoteTime>,
) -> Option<bald_input_cache_patch::PatchFile> {
    if c.renamed {
        return None;
    }
    let entry = loaded.index.get(c.cache_path.as_bytes())?;
    if !entry.patch_intact() || entry.patch != blob(&data)? {
        return None;
    }
    Some(bald_input_cache_patch::PatchFile {
        protected_tails: Vec::new(),
        route_changes: Vec::new(),
        member_drifts: None,
        branches_changed: false,
        symbol_sizes_changed: false,
        path: c.path.to_owned(),
        input_size: data.len() as u64,
        data,
        secs: Vec::new(),
        drifted: Vec::new(),
        symsize_commits: Vec::new(),
        note_size_off: c.size_field_off,
        note_mtime_off: c.mtime_field_off,
        note_chash_off: c.chash_field_off,
        entry_mtime_off: bald_input_cache_format::CacheEntryRecord::mtime_field_offset(entry.entry_off)?,
        new_chash: hash,
        new_patch_check: bald_input_cache_check::blob_check(entry.patch),
        additional_checks: Vec::new(),
        key_renames: Vec::new(),
        verified_time: time,
    })
}
