use bald_input_load::InputContext;
use bald_macho_patch_snapshot::record::{InputFile, PatchSource, record};
use bald_macho_patch_snapshot::{image_uuid, path_beside};
use std::path::{Path, PathBuf};

/// After a full link, record the snapshot a later link patches from. It
/// runs in the forked child once the link is complete; on any failure the
/// old snapshot is removed, since its UUID no longer matches anyway.
pub fn record_after_link<'link>(
    context: &InputContext<'link>,
    inputs: Vec<PathBuf>,
    source: PatchSource<'link>,
    output: PathBuf,
) {
    let Some(cache) = context.cache_read().cache_path() else {
        return;
    };
    let snapshot_path = path_beside(cache);
    let state_path = bald_macho_incr_state::path_beside(cache);
    context.defer(move |context| {
        if save(context, &inputs, &source, &output, &snapshot_path).is_none() {
            let _ = std::fs::remove_file(&snapshot_path);
        }
        // An incremental image's state, without which a later link cannot
        // re-place changed objects; a stale one names another UUID.
        let state = read_head(&output)
            .and_then(|head| image_uuid(&head))
            .and_then(|uuid| bald_macho_incr_place::record::record(uuid, &source));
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

fn save(
    context: &InputContext<'_>,
    inputs: &[PathBuf],
    source: &PatchSource<'_>,
    output: &Path,
    snapshot_path: &Path,
) -> Option<()> {
    let uuid = image_uuid(&read_head(output)?)?;
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for path in inputs.iter().filter(|path| seen.insert(*path)) {
        if let Some(file) = input_file(context, path) {
            files.push(file);
        }
    }
    record(uuid, &files, source).save(snapshot_path)
}

/// A loose object or an archive, with its members as the link named them;
/// `None` for dylibs, stubs and anything else a patch never rewrites.
pub(crate) fn input_file<'link>(
    context: &InputContext<'link>,
    path: &Path,
) -> Option<InputFile<'link>> {
    let data = bald_input_load::mmap_input(context, path).ok()?;
    let name = path.to_str()?;
    if data.starts_with(&bald_macho_types::MH_MAGIC_64.to_le_bytes()) {
        return Some(InputFile {
            path: name.to_owned(),
            data,
            members: None,
        });
    }
    if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return None;
    }
    let name = context.storage().retain(name.to_owned()).as_str();
    let members = bald_input_archive::parse_archive(context, name, data, false).ok()?;
    Some(InputFile {
        path: name.to_owned(),
        data,
        members: Some(
            members
                .into_iter()
                .map(|member| (member.name, member.data))
                .collect(),
        ),
    })
}

/// The output's first 64 KiB, which hold its load commands.
pub(crate) fn read_head(output: &Path) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut head = Vec::new();
    std::fs::File::open(output)
        .ok()?
        .take(64 << 10)
        .read_to_end(&mut head)
        .ok()?;
    Some(head)
}
