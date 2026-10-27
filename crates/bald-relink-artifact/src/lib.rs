//! Retain a layout-derived map for null or strictly in-place relinks. The
//! shared output proof runs first; this sealed record binds the map to that
//! exact output generation. Resizing/re-placement must regenerate the map.
use bald_input_cache_state::CacheRead;
use std::path::{Path, PathBuf};

fn path(cache: &Path) -> PathBuf {
    let mut path = cache.as_os_str().to_owned();
    path.push(".relink-map");
    path.into()
}

/// A map also depends on input names and symbol metadata that a stripped
/// output may omit. Bind those source bytes, not merely the output's inode.
/// Full links take this before recording consumes the notes; fast links read
/// the committed note hashes. Unknown hashes decline reuse conservatively.
pub fn input_manifest(cache: CacheRead<'_>) -> Option<u64> {
    let mut inputs = std::collections::BTreeMap::new();
    let notes = cache.recorded_inputs();
    if notes.is_empty() {
        if bald_input_cache_state::cache_stale(cache) {
            return None;
        }
        let loaded = cache.loaded()?;
        let mut notes =
            bald_input_cache_notes::DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)?;
        for _ in 0..notes.counts.notes {
            let note = notes.cursor.next_note()?;
            if note.content_hash == 0 {
                return None;
            }
            inputs.insert(note.path.to_owned(), (note.size, note.content_hash));
        }
    } else {
        for note in notes {
            inputs.insert(
                note.path,
                (
                    note.size,
                    note.content_hash
                        .unwrap_or_else(|| bald_input_fingerprint::probe_hash(note.data)),
                ),
            );
        }
    }
    let mut bytes = Vec::new();
    for (name, (size, hash)) in inputs {
        bytes.extend_from_slice(&(name.len() as u64).to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&hash.to_le_bytes());
    }
    Some(bald_input_fingerprint::probe_hash(&bytes))
}

/// Before any full link, retire the old layout's artifact. A failed retire
/// vetoes cache reuse, rather than certifying an old map with a new output.
pub fn forget(context: &bald_input_load::InputContext<'_>) {
    if let Some(cache) = context.cache_read().cache_path() {
        let path = path(cache);
        if std::fs::remove_file(&path).is_err() && path.exists() {
            bald_input_cache_state::veto_null(context.cache_recorder());
        }
    }
}

/// The cached map after the shared cache has proved its output generation.
pub fn load(cache: CacheRead<'_>) -> Option<Vec<u8>> {
    cache.loaded()?;
    let path = path(cache.cache_path()?);
    let size = std::fs::metadata(&path).ok()?.len();
    if size > 64 << 20 {
        return None;
    }
    let bytes = bald_input_cache_io::read_regular(&path).ok()?;
    if bytes.get(..8)? != b"BRLMAP\0\x02" {
        return None;
    }
    let stored = u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?);
    if stored != bald_input_fingerprint::probe_hash(bytes.get(16..)?) {
        return None;
    }
    let output = cache.output_path()?;
    let digest = bald_input_cache_io::output_digest::take(output, None, None)?.bytes();
    if bytes.get(16..36)? != digest {
        return None;
    }
    if bytes.get(36..44)? != input_manifest(cache)?.to_le_bytes() {
        return None;
    }
    Some(bytes.get(44..)?.to_vec())
}

/// Record only a published output and published map, never their working files.
pub fn save(cache: &Path, output: &Path, map: &Path, manifest: u64) {
    let record = || -> Option<()> {
        if std::fs::metadata(map).ok()?.len() > (64 << 20) - 56 {
            return None;
        }
        let bytes = bald_input_cache_io::read_regular(map).ok()?;
        save_payload(cache, output, &bytes, manifest)
    };
    if record().is_none() {
        let _ = std::fs::remove_file(path(cache));
    }
}

/// Withdraw the record of a generation that was published and then rolled
/// back (see `OutputTransaction::after_publish`).
pub fn retract(cache: &Path) {
    let _ = std::fs::remove_file(path(cache));
}

/// Retain a bounded artifact payload, sealed to image and input generation.
/// The caller encodes any artifact paths or formats needed for replay.
pub fn save_payload(cache: &Path, output: &Path, payload: &[u8], manifest: u64) -> Option<()> {
    let record = || -> Option<()> {
        if payload.len() > (64 << 20) - 56 {
            return None;
        }
        let mut bytes = b"BRLMAP\0\x02".to_vec();
        let mut sealed = bald_input_cache_io::output_digest::take(output, None, None)?
            .bytes()
            .to_vec();
        sealed.extend_from_slice(&manifest.to_le_bytes());
        sealed.extend_from_slice(payload);
        bytes.extend_from_slice(&bald_input_fingerprint::probe_hash(&sealed).to_le_bytes());
        bytes.extend(sealed);
        bald_atomic_write::replace(&path(cache), &bytes).ok()
    };
    let result = record();
    if result.is_none() {
        let _ = std::fs::remove_file(path(cache));
    }
    result
}

pub fn after_publish(
    cache: CacheRead<'_>,
    output: &Path,
    map: &Path,
    transaction: &bald_output_io::OutputTransaction,
) -> anyhow::Result<()> {
    let cache_read = cache;
    if let Some(cache) = cache.cache_path() {
        let (cache, output, map) = (cache.to_owned(), output.to_owned(), map.to_owned());
        let manifest = input_manifest(cache_read);
        let retract = path(&cache);
        transaction.after_publish(
            move || {
                if let Some(manifest) = manifest {
                    save(&cache, &output, &map, manifest);
                } else {
                    let _ = std::fs::remove_file(path(&cache));
                }
            },
            move || {
                let _ = std::fs::remove_file(retract);
            },
        )?;
    }
    Ok(())
}

/// Recreate the map even if a build system deleted or edited its old copy.
pub fn replay(
    cache: CacheRead<'_>,
    output: &Path,
    map: &Path,
    bytes: &[u8],
    transaction: &bald_output_io::OutputTransaction,
) -> anyhow::Result<()> {
    bald_output_io::write_artifact(map, bytes, transaction)?;
    after_publish(cache, output, map, transaction)
}
