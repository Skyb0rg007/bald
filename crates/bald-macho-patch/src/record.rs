use bald_input_load::InputContext;
use bald_macho_patch_snapshot::record::{InputFile, PatchSource, record};
use bald_macho_patch_snapshot::{image_uuid, path_beside};
use std::path::{Path, PathBuf};

/// Positions in the resolved input list, without retaining or cloning argv.
pub fn direct_positions<'a>(paths: &[PathBuf], direct: impl Iterator<Item = &'a str>) -> Vec<Option<usize>> {
    let positions: rustc_hash::FxHashMap<_, _> =
        paths.iter().enumerate().map(|(index, path)| (path.as_path(), index)).collect();
    direct.map(|path| positions.get(Path::new(path)).copied()).collect()
}

/// After a full link, record the snapshot a later link patches from. It
/// runs in the forked child once the link is complete; on any failure the
/// old snapshot is removed, since its UUID no longer matches anyway.
pub fn record_after_link<'link>(
    context: &InputContext<'link>,
    inputs: Vec<PathBuf>,
    direct: Vec<Option<usize>>,
    mut source: PatchSource<'link>,
    output: PathBuf,
    uuid: Option<[u8; 16]>,
) {
    let Some(cache) = context.cache_read().cache_path() else {
        return;
    };
    let snapshot_path = path_beside(cache);
    let state_path = bald_macho_incr_state::path_beside(cache);
    context.defer_before_cache(move |context| {
        let notes = context.cache_read().recorded_inputs();
        // Private copies keep the generation used to link. Mapped inputs
        // must retain their original identities through snapshot construction;
        // deleted files still hold the bytes the link read.
        let unchanged = || {
            notes.iter().all(|note| {
                if note.stable {
                    return true;
                }
                let path = context.resolve(Path::new(&note.path));
                std::fs::metadata(&path).is_ok_and(|metadata| {
                    metadata.len() == note.size && bald_input_name::note_time(&metadata) == note.time
                }) || bald_input_cache_io::vanished(&path)
            })
        };
        // Build from the bytes read by this link, then check their original
        // identities before publication. One post-read check covers the
        // complete snapshot construction interval without a duplicate sweep.
        let original: rustc_hash::FxHashMap<_, _> = notes.iter().map(|note| (note.path.as_str(), note.data)).collect();
        let snapshot = uuid.and_then(|uuid| snapshot(context, &inputs, &direct, &mut source, uuid, &original));
        // An incremental image's state, without which a later link cannot
        // re-place changed objects; a stale one names another UUID.
        let state = uuid.and_then(|uuid| bald_macho_incr_record::record(uuid, &source));
        if !unchanged() || uuid.is_none() || read_head(&output).and_then(|head| image_uuid(&head)) != uuid {
            let _ = std::fs::remove_file(&snapshot_path);
            let _ = std::fs::remove_file(&state_path);
            bald_output_retain::forget(cache);
            return;
        }
        // Where the debug map names objects, which the first patch would
        // otherwise read the whole symbol table to find.
        let snapshot = snapshot.map(|mut snapshot| {
            if let Some(names) = uuid.and_then(|uuid| debug_names(&output, uuid)) {
                snapshot.debug_map = bald_macho_patch_snapshot::DebugMap { image: snapshot.uuid, names };
            }
            snapshot
        });
        if snapshot.and_then(|snapshot| snapshot.save(&snapshot_path)).is_none() {
            let _ = std::fs::remove_file(&snapshot_path);
        }
        let saved = state.and_then(|state| state.save(&state_path));
        if saved.is_none() {
            let _ = std::fs::remove_file(&state_path);
        }
        // The copy of an incremental output the next link restores if the
        // output is deleted, as rustc deletes it.
        match (saved, context.cache_read().cache_path()) {
            (Some(()), Some(cache)) => bald_output_retain::retain(&output, cache),
            (None, Some(cache)) => bald_output_retain::forget(cache),
            _ => {}
        }
    });
}

fn snapshot<'link>(
    context: &InputContext<'link>,
    inputs: &[PathBuf],
    direct: &[Option<usize>],
    source: &mut PatchSource<'_>,
    uuid: [u8; 16],
    original: &rustc_hash::FxHashMap<&str, &'link [u8]>,
) -> Option<bald_macho_patch_snapshot::Snapshot> {
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    // Autolinked archives participate in provider selection too, even though
    // they were not among the driver's explicit input paths.
    let mut archives: Vec<_> = original
        .iter()
        .filter(|(_, data)| data.starts_with(bald_ar::ARCHIVE_MAGIC) || data.starts_with(bald_ar::THIN_MAGIC))
        .map(|(&name, _)| Path::new(name))
        .collect();
    archives.sort_unstable();
    for path in inputs.iter().map(PathBuf::as_path).chain(archives).filter(|path| seen.insert(*path)) {
        let data = *original.get(path.to_str()?)?;
        if let Some(file) = input_bytes(context, path, data) {
            files.push(file);
        }
    }
    let positions: rustc_hash::FxHashMap<_, _> =
        files.iter().enumerate().map(|(index, file)| (file.path.as_str(), index)).collect();
    let direct_files = direct
        .iter()
        .map(|position| Some(positions.get(inputs.get((*position)?)?.to_str()?).copied()))
        .collect::<Option<Vec<_>>>()?;
    Some(record(uuid, context.cache_recorder().next_generation(), direct_files, &files, source))
}

/// Parse original loose-object or archive bytes without reopening the path.
fn input_bytes<'link>(context: &InputContext<'link>, path: &Path, data: &'link [u8]) -> Option<InputFile<'link>> {
    let name = path.to_str()?;
    if data.starts_with(&bald_macho_types::MH_MAGIC_64.to_le_bytes()) {
        return Some(InputFile { path: name.to_owned(), data, members: None });
    }
    let thin = data.starts_with(bald_ar::THIN_MAGIC);
    if !thin && !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return None;
    }
    let name = context.storage().retain(name.to_owned()).as_str();
    let members = bald_input_archive::parse_archive_at_path(context, name, path, data, thin).ok()?;
    Some(InputFile {
        path: name.to_owned(),
        data,
        members: Some(members.into_iter().map(|member| (member.name, member.data)).collect()),
    })
}

/// [`bald_macho_patch_snapshot::debug_names::in_image`] of the output,
/// if it is the image whose UUID is `uuid`.
fn debug_names(output: &Path, uuid: [u8; 16]) -> Option<Vec<bald_macho_patch_snapshot::DebugName>> {
    let file = std::fs::File::open(output).ok()?;
    // SAFETY: a read-only view of the published output, which links replace
    // by renaming a staged file over it but where no staging file can be made.
    let image = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    (image_uuid(&image) == Some(uuid)).then(|| bald_macho_patch_snapshot::debug_names::in_image(&image)).flatten()
}

/// The output's first 64 KiB, which hold its load commands.
fn read_head(output: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut head = Vec::new();
    std::fs::File::open(output).ok()?.take(64 << 10).read_to_end(&mut head).ok()?;
    Some(head)
}

#[cfg(all(test, unix))]
mod tests;
