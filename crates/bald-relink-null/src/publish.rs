use bald_cache_metadata_types::ArgumentIdentity;
use bald_input_cache_format::{CacheHeader, seal_notes};
use bald_input_cache_io::namespace;
use bald_input_cache_notes::{CacheNoteRecord, cache_notes_encoded_len, encode_cache_notes};
use bald_input_cache_state::{FinalizedCache, args_identity, null_allowed};
use bald_input_fingerprint::{UNKNOWN_CONTENT_HASH, probe_hash};
use bald_input_name::NoteTime;
use std::io::{Error, Result, Write};

/// A normal cache wire image with a complete input manifest and no derived
/// records. Publication follows successful output commit and uses the identity
/// captured before release, including the existing fork/coarse-time safeguards.
pub fn publish(finalized: FinalizedCache<'_>) -> Result<()> {
    let (cache, mut pending) = finalized.into_parts();
    let reject = || Error::other("cold null proof unavailable");
    if !cfg!(unix) || !null_allowed(cache.read()) || !pending.records.is_empty() {
        return Err(reject());
    }
    let out = cache.output_path().ok_or_else(reject)?;
    let output = bald_input_cache_store::output_identity(cache, out).ok_or_else(reject)?;
    if output.digest().is_none() || output.identity().size > 64 << 20 {
        return Err(reject());
    }
    let side = super::path(cache.cache_path().ok_or_else(reject)?);
    let main_args = args_identity(cache.read()).ok_or_else(reject)?;
    // Both the primary and compact namespaces join the strict proof identity.
    let args = namespace::bind(&side, ArgumentIdentity::new(main_args.args_hash(), 1, 0))
        .ok_or_else(reject)?;
    // Hashes were captured before release. Bind their exact source views
    // before the existing final identity checks; never read mutable inputs here.
    let blueprint = cache.read().cold_layout().and_then(|capture| {
        bald_relink_lazy_layout::codec::prepare(
            pending.generation,
            args.args_hash(),
            capture.take(),
            &pending.notes,
        )
    });
    let keys = cache.name_hash_keys().ok_or_else(reject)?;
    pending.notes.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    let mut notes: Vec<CacheNoteRecord<'_>> = Vec::with_capacity(pending.notes.len());
    let bytes = pending
        .notes
        .iter()
        .try_fold(0u64, |sum, n| sum.checked_add(n.size))
        .ok_or_else(reject)?;
    if bytes > 64 << 20 {
        return Err(reject());
    }
    for note in &pending.notes {
        // A racy source must have been copied before parsing. Require an exact
        // raw view and the same opened generation around deferred hashing.
        let current = || {
            std::fs::metadata(&note.path).is_ok_and(|metadata| {
                metadata.is_file()
                    && metadata.len() == note.size
                    && bald_input_name::note_time(&metadata) == note.time
            })
        };
        if note.size != note.data.len() as u64 || (note.racy && !note.stable) {
            return Err(reject());
        }
        let hash = if note.racy {
            note.content_hash.unwrap_or_else(|| probe_hash(note.data))
        } else {
            UNKNOWN_CONTENT_HASH
        };
        if (note.racy && hash == UNKNOWN_CONTENT_HASH) || note.time.stamp == 0 || !current() {
            return Err(reject());
        }
        let record = CacheNoteRecord {
            path: &note.path,
            size: note.size,
            time: NoteTime {
                stamp: if note.racy { 0 } else { note.time.stamp },
                ..note.time
            },
            content_hash: hash,
        };
        if let Some(old) = notes.last().filter(|old| old.path == record.path) {
            if old.size != record.size || old.time != record.time || old.content_hash != hash {
                return Err(reject());
            }
        } else {
            notes.push(record);
        }
    }
    if !(129..=65536).contains(&notes.len()) {
        return Err(reject());
    }
    pending.misses.sort_unstable();
    pending.misses.dedup();
    let length = cache_notes_encoded_len(
        notes.iter().map(|n| n.path),
        pending.misses.iter(),
        pending.direct_inputs.iter(),
    )
    .ok_or_else(reject)?;
    if length > 16 << 20 {
        return Err(reject());
    }
    let offset = CacheHeader::data_offset(0).ok_or_else(reject)?;
    let mut data = vec![0; offset.checked_add(length).ok_or_else(reject)?];
    CacheHeader {
        generation: pending.generation,
        code_root: [0; 16],
        entry_count: 0,
        args_hash: args.args_hash(),
        rename_args_hash: 0,
        output,
        notes_offset: offset,
        notes_len: length,
        build_id_offset: 0,
        build_id_len: 0,
        build_id_kind: 0,
        incremental: false,
        recent_relink: true,
        size_relocations: false,
    }
    .encode_into(keys, &mut data);
    encode_cache_notes(
        notes.into_iter(),
        pending.misses.iter(),
        pending.direct_inputs.iter(),
        &mut data[offset..],
    )
    .ok_or_else(reject)?;
    seal_notes(&mut data).ok_or_else(reject)?;
    let parent = side
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&data)?;
    file.persist(&side).map_err(|e| e.error)?;
    if let Some(bytes) = blueprint {
        let _ = bald_relink_lazy_layout::codec::publish(&side, &bytes);
    }
    Ok(())
}
