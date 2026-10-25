//! Prove that a relink only changes plain section bytes, and write them
//! into the existing output.

use crate::image::{OutputImage, Pages};
use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_macho_input::MachoObject;
use bald_macho_patch_snapshot::fingerprint::{
    content, raw_bytes, structure, supported, window_bytes, windows,
};
use bald_macho_patch_snapshot::record::{member_name, selection_symbols};
use bald_macho_patch_snapshot::{
    FileRecord, MemberKind, MemberRecord, ObjectRecord, Snapshot, path_beside,
};
use bald_output_io::OutputTransaction;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

pub struct PatchRequest<'a, 'link, 'cache> {
    pub context: &'a InputContext<'link>,
    pub cache: CacheCommit<'cache>,
    pub output: &'a Path,
    pub transaction: &'a OutputTransaction,
}

/// Patch the output for `changes` and commit the cache, or say why the
/// link must run in full. Nothing is written unless every change is proven.
pub fn patch(request: &PatchRequest<'_, '_, '_>, changes: &ForeignChanges) -> Result<(), String> {
    let cache_path = request
        .cache
        .cache_path()
        .ok_or_else(|| String::from("no relink cache"))?;
    let snapshot_path = path_beside(cache_path);
    let mut snapshot = bald_input_cache_io::read_regular(&snapshot_path)
        .ok()
        .and_then(|bytes| Snapshot::decode(&bytes))
        .ok_or_else(|| String::from("no patch snapshot"))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!cfg!(target_os = "macos"))
        .open(request.output)
        .map_err(|_| String::from("the output cannot be opened"))?;
    let loaded = request
        .context
        .cache_read()
        .loaded()
        .ok_or_else(|| String::from("no relink cache"))?;
    if snapshot.generation != loaded.generation {
        return Err("the patch snapshot describes another cache generation".into());
    }
    let incoming = changes
        .cache
        .rename
        .as_ref()
        .map_or(&[][..], |rename| rename.renamed.as_slice());
    let renamed = snapshot
        .input_renames(loaded.notes, loaded.notes_off, incoming)
        .ok_or("the snapshot input positions do not match the cache")?
        .paths;
    let previous: rustc_hash::FxHashMap<_, _> = renamed
        .iter()
        .map(|(old, new)| (new.as_str(), old.as_str()))
        .collect();
    let identity = bald_input_cache_io::stat_file(&file)
        .ok_or_else(|| String::from("the output cannot be read"))?;
    if (
        identity.size,
        identity.mtime_ns,
        identity.inode,
        identity.device,
    ) != (
        loaded.out_size,
        loaded.out_mtime_ns,
        loaded.out_ino,
        loaded.out_dev,
    ) || !file
        .metadata()
        .is_ok_and(|md| bald_input_name::change_time_ns(&md) == loaded.out_ctime_ns)
    {
        return Err("the output changed".into());
    }
    let image = OutputImage::read(&file)
        .ok_or_else(|| String::from("the output is not a signed image bald wrote"))?;
    if image.uuid != snapshot.uuid {
        return Err("the patch snapshot describes another image".into());
    }
    let mut pages = Pages::new(&file, &image);
    // Debug-map object names to rewrite: archive members rustc renamed,
    // as `archive(member)` under the archive's old path.
    let mut member_renames = Vec::new();
    for changed in &changes.files {
        let original = previous
            .get(changed.path.as_str())
            .copied()
            .unwrap_or(&changed.path);
        let record = (snapshot.files.iter_mut())
            .find(|file| file.path == original)
            .ok_or_else(|| {
                String::from("a changed input is not an object or archive the snapshot recorded")
            })?;
        patch_file(
            request.context,
            record,
            changed,
            &mut pages,
            &mut member_renames,
        )?;
    }
    if !renamed.is_empty() || !member_renames.is_empty() {
        rename_debug_map(&file, &image, &renamed, &member_renames, &mut pages)?;
        for file in &mut snapshot.files {
            if let Some((_, new)) = renamed.iter().find(|(old, _)| *old == file.path) {
                file.path.clone_from(new);
            }
        }
    }
    let (writes, uuid) = pages
        .sign(&image)
        .ok_or_else(|| String::from("the output's signature cannot be updated"))?;
    let dense = cfg!(target_os = "macos")
        && image.code_limit > 2 << 20
        && writes.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() > image.code_limit / 2;
    let replacement = if dense {
        bald_output_io::fresh_signed_patch(request.output, request.transaction).map(Some)
    } else {
        bald_output_io::stage_signed_patch(request.output, &file, request.transaction)
    }
    .map_err(|error| format!("the output cannot be staged: {error}"))?;
    let source = &file;
    let file = replacement.as_ref().unwrap_or(source);
    #[cfg(target_os = "macos")]
    {
        let ranges: Vec<_> = writes
            .iter()
            .map(|(at, bytes)| (*at as u64, bytes.as_slice()))
            .collect();
        let len = file.metadata().map_err(|error| error.to_string())?.len();
        let written = if dense {
            bald_output_clone::rewrite(
                file,
                source,
                &ranges,
                source.metadata().map_err(|e| e.to_string())?.len(),
            )
        } else {
            bald_output_clone::write(file, source, &ranges, len)
        };
        written.map_err(|error| format!("cannot write the signed patch: {error}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    for (at, bytes) in &writes {
        file.write_all_at(bytes, *at as u64)
            .map_err(|_| String::from("the output cannot be written"))?;
    }
    request
        .transaction
        .publish()
        .map_err(|error| format!("the output cannot be published: {error}"))?;
    bald_input_cache_io::touch_modified(request.output)
        .map_err(|_| String::from("the output cannot be touched"))?;
    let dirty: Vec<_> = (writes.iter())
        .map(|(at, bytes)| *at..at + bytes.len())
        .collect();
    bald_fast_relink_commit::commit_foreign(request.cache, changes, &dirty);
    snapshot.uuid = uuid;
    request.context.defer(move |_| {
        if snapshot.save(&snapshot_path).is_none() {
            let _ = std::fs::remove_file(&snapshot_path);
        }
    });
    Ok(())
}

fn patch_file(
    context: &InputContext<'_>,
    record: &mut FileRecord,
    changed: &ChangedInput,
    pages: &mut Pages<'_>,
    member_renames: &mut Vec<(String, String)>,
) -> Result<(), String> {
    if !record.archive {
        let [member] = record.members.as_mut_slice() else {
            return Err("a changed object has no record".into());
        };
        return patch_member(
            member,
            &changed.path,
            changed.data,
            changed.content_hash,
            pages,
        );
    }
    if !changed.data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return Err("a changed archive is no longer an archive".into());
    }
    // The archive parser names members for the life of the link.
    let name: &'static str = Box::leak(changed.path.clone().into_boxed_str());
    let data: &'static [u8] = changed.data;
    let members = bald_input_archive::parse_archive(context, name, data, false)
        .map_err(|_| String::from("a changed archive does not parse"))?;
    if members.len() != record.members.len() {
        return Err("a changed archive gained or lost members".into());
    }
    // Members match by codegen unit (`bald_rustc_unit_name`), in the
    // order that placed them: a rustc rebuild renames only each unit's
    // per-invocation component, keeping its length.
    let now_names: Vec<String> = (members.iter())
        .map(|member| member_name(name, member.name))
        .collect();
    let pairs = bald_rustc_unit_name::match_units(
        record.members.iter().map(|member| member.name.as_str()),
        now_names.iter().map(String::as_str),
    );
    if (pairs.iter().enumerate()).any(|(index, &pair)| pair != Some(index)) {
        return Err("a changed archive's members were replaced or reordered".into());
    }
    for ((member, recorded), now) in members.iter().zip(&mut record.members).zip(now_names) {
        if now != recorded.name {
            if now.len() != recorded.name.len() {
                return Err("a changed archive's member was renamed to another length".into());
            }
            member_renames.push((
                format!("{}({})", changed.cache_path, recorded.name),
                format!("{}({})", changed.cache_path, now),
            ));
            recorded.name = now;
        }
        patch_member(
            recorded,
            member.name,
            member.data,
            bald_input_fingerprint::probe_hash(member.data),
            pages,
        )?;
    }
    Ok(())
}

fn patch_member(
    record: &mut MemberRecord,
    name: &str,
    data: &[u8],
    content: u64,
    pages: &mut Pages<'_>,
) -> Result<(), String> {
    // Loose inputs carry the stable-read hash already proved by inspection.
    if content == record.content {
        return Ok(());
    }
    if bald_macho_patch_snapshot::loading::Loading::of(data) != Some(record.loading) {
        return Err(
            "a changed input's architecture, Objective-C roots or autolink commands changed".into(),
        );
    }
    match &mut record.kind {
        MemberKind::Unlinked { symbols } => {
            // Selection reads only external names: the member stays out.
            let now = selection_symbols(name, data, None);
            if now == u64::MAX || now != *symbols {
                return Err(
                    "an archive member the link left out now defines or needs other symbols".into(),
                );
            }
        }
        MemberKind::Linked(object) => {
            let parsed = bald_macho_input::parse_bytes(name.to_owned(), data)
                .map_err(|_| String::from("a changed object does not parse"))?;
            patch_object(object, &parsed, pages)?;
        }
    }
    record.content = content;
    Ok(())
}

fn patch_object(
    record: &mut ObjectRecord,
    object: &MachoObject<'_>,
    pages: &mut Pages<'_>,
) -> Result<(), String> {
    if record.structure == 0 || !supported(object) {
        return Err("a changed object is of a kind a patch cannot rewrite".into());
    }
    if structure(object) != record.structure || object.sections.len() != record.sections.len() {
        return Err("a changed object's symbols, relocations or section shapes changed".into());
    }
    for (section, recorded) in object.sections.iter().zip(&mut record.sections) {
        // Placed plain bytes are compared with the validated output pages.
        // Zero never proves equality: retain hashes for derived/unplaced data.
        let now = if recorded.patchable && !recorded.atoms.is_empty() {
            0
        } else {
            content(object, section)
        };
        if now != 0 && now == recorded.content {
            continue;
        }
        // These inputs feed generated tables even when they have no placed
        // atoms: compact unwind is consumed, frames may be pruned, and all
        // but the first Objective-C image-info record are coalesced away.
        // Their edits must run the corresponding planner and validation.
        if matches!(
            section.sectname.as_str(),
            "__compact_unwind" | "__eh_frame" | "__objc_imageinfo"
        ) {
            return Err(format!(
                "changed {} metadata needs regenerated tables",
                section.sectname
            ));
        }
        let windows_now = window_bytes(object, section);
        // A section with no placed atoms (debug info, dead code) never
        // reaches the output.
        if !recorded.atoms.is_empty() {
            let place = || format!("{}({},{})", object.name, section.segname, section.sectname);
            if !recorded.patchable {
                return Err(format!(
                    "changed bytes in {} are in a section a patch cannot rewrite",
                    place()
                ));
            }
            if windows_now != recorded.windows {
                return Err(format!(
                    "changed bytes in {} are under a relocation or optimization hint",
                    place()
                ));
            }
            let bytes = raw_bytes(object, section);
            let windows = windows(object, section);
            for atom in &recorded.atoms {
                copy_atom(bytes, &windows, atom, pages)?;
            }
        }
        recorded.content = now;
        recorded.windows = windows_now;
    }
    Ok(())
}

/// Copy an atom's bytes into place, leaving each window's output bytes:
/// those hold what the linker made of the relocation, which is unchanged.
fn copy_atom(
    bytes: &[u8],
    windows: &[(u64, u64)],
    atom: &bald_macho_patch_snapshot::AtomRecord,
    pages: &mut Pages<'_>,
) -> Result<(), String> {
    let end = atom.start + atom.size;
    let mut at = atom.start;
    let copy = |from: u64, to: u64, pages: &mut Pages<'_>| -> Result<(), String> {
        if from < to {
            let source = bytes
                .get(from as usize..to as usize)
                .ok_or_else(|| String::from("an atom lies outside its section"))?;
            pages
                .write((atom.output + from - atom.start) as usize, source)
                .ok_or_else(|| String::from("an atom lies outside the signed image"))?;
        }
        Ok(())
    };
    for &(offset, width) in windows {
        if offset + width <= at || offset >= end {
            continue;
        }
        copy(at, offset.max(at), pages)?;
        at = (offset + width).min(end);
    }
    copy(at, end, pages)
}

/// Whether the output's debug map names an input `renamed` moves away: a
/// null link leaves the output as it is, so its `N_OSO` (and `N_SO`) paths
/// would keep the old names a full link no longer writes. An output that
/// cannot be read counts as naming them.
pub fn debug_map_names(output: &Path, renamed: &[(String, String)]) -> bool {
    const N_SO: u8 = 0x64;
    const N_OSO: u8 = 0x66;
    if renamed.is_empty() {
        return false;
    }
    let names = || -> Option<bool> {
        let file = std::fs::File::open(output).ok()?;
        let (symoff, nsyms, stroff, strsize) = OutputImage::read(&file)?.symtab;
        let mut symbols = vec![0u8; nsyms.checked_mul(16)?];
        file.read_exact_at(&mut symbols, symoff as u64).ok()?;
        let mut strings = vec![0u8; strsize];
        file.read_exact_at(&mut strings, stroff as u64).ok()?;
        let mut resolver = bald_macho_debug::OsoPathResolver::default();
        let old: rustc_hash::FxHashSet<String> = (renamed.iter())
            .flat_map(|(old, _)| [Some(old.clone()), resolver.resolve(old).ok()])
            .flatten()
            .collect();
        Some(symbols.as_chunks::<16>().0.iter().any(|symbol| {
            let strx = u32::from_le_bytes([symbol[0], symbol[1], symbol[2], symbol[3]]) as usize;
            let name = strings.get(strx..).unwrap_or_default();
            // A path ends at its NUL, or at an archive member's '('.
            let path = &name[..(name.iter())
                .position(|&byte| byte == 0 || byte == b'(')
                .unwrap_or(name.len())];
            matches!(symbol[4], N_SO | N_OSO)
                && std::str::from_utf8(path).is_ok_and(|path| old.contains(path))
        }))
    };
    names().unwrap_or(true)
}

/// Point the debug map at the renamed inputs. An `N_OSO` names each object
/// by its absolute path, an archive's as `archive(member)`; an `N_SO` names
/// an object without a DWARF source path by its name as given. A rename
/// keeps each one's length.
fn rename_debug_map(
    file: &std::fs::File,
    image: &OutputImage,
    renamed: &[(String, String)],
    member_renames: &[(String, String)],
    pages: &mut Pages<'_>,
) -> Result<(), String> {
    const N_SO: u8 = 0x64;
    const N_OSO: u8 = 0x66;
    let mut resolver = bald_macho_debug::OsoPathResolver::default();
    let mut resolve = |pairs: &[(String, String)]| -> Result<Vec<(String, String)>, String> {
        (pairs.iter())
            .map(|(old, new)| {
                let old = resolver.resolve(old).map_err(|error| error.to_string())?;
                let new = resolver.resolve(new).map_err(|error| error.to_string())?;
                if old.len() == new.len() {
                    Ok((old, new))
                } else {
                    Err("a rename changes a debug map path's length".into())
                }
            })
            .collect()
    };
    let (paths, members) = (resolve(renamed)?, resolve(member_renames)?);
    let resolved = Renames::new(&paths, &members);
    let raw = Renames::new(renamed, member_renames);
    let longest = resolved.longest.max(raw.longest);
    let (symoff, nsyms, stroff, strsize) = image.symtab;
    let mut symbols = vec![0u8; nsyms * 16];
    file.read_exact_at(&mut symbols, symoff as u64)
        .map_err(|_| String::from("the output's symbol table cannot be read"))?;
    for symbol in symbols.as_chunks::<16>().0 {
        let renames = match symbol[4] {
            N_OSO => &resolved,
            N_SO => &raw,
            _ => continue,
        };
        let strx = u32::from_le_bytes(symbol[..4].try_into().unwrap_or_default()) as usize;
        let len = (longest + 1).min(strsize.saturating_sub(strx));
        let at = stroff + strx;
        let name = pages
            .read(at, len)
            .ok_or_else(|| String::from("the output's string table cannot be read"))?;
        for new in renames.apply(&name) {
            pages
                .write(at, new)
                .ok_or_else(|| String::from("the output's string table cannot be written"))?;
        }
    }
    Ok(())
}

/// Old and new object names: whole archive-member names, spelled under the
/// archive's old path, and input paths.
struct Renames<'a> {
    members: rustc_hash::FxHashMap<&'a [u8], &'a [u8]>,
    paths: rustc_hash::FxHashMap<&'a [u8], &'a [u8]>,
    longest: usize,
}

impl<'a> Renames<'a> {
    fn new(paths: &'a [(String, String)], members: &'a [(String, String)]) -> Self {
        let map = |pairs: &'a [(String, String)]| {
            (pairs.iter())
                .map(|(old, new)| (old.as_bytes(), new.as_bytes()))
                .collect::<rustc_hash::FxHashMap<_, _>>()
        };
        Self {
            members: map(members),
            paths: map(paths),
            longest: (paths.iter().chain(members))
                .map(|(old, _)| old.len())
                .max()
                .unwrap_or(0),
        }
    }

    /// What to write over the start of `name` (read up to its NUL), in
    /// order: a renamed member's whole name, then a renamed path, which ends
    /// at the string's end or at an archive member's '('.
    fn apply(&self, name: &[u8]) -> impl Iterator<Item = &'a [u8]> {
        let whole = name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len());
        let path = (name.iter())
            .position(|&byte| byte == 0 || byte == b'(')
            .unwrap_or(name.len());
        (self.members.get(&name[..whole]).copied().into_iter())
            .chain(self.paths.get(&name[..path]).copied())
    }
}
