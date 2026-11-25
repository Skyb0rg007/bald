//! Proof and signing of plain edits, preserving the original Mach-O output.
#![cfg(unix)]
mod image;
use crate::image::{OutputImage, Pages};
use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_load::InputContext;
use bald_macho_input::MachoObject;
use bald_macho_patch_snapshot::fingerprint::{
    can_omit_member_hash, content, raw_bytes, structure, supported, window_bytes, windows,
};
use bald_macho_patch_snapshot::record::{member_name, selection_symbols};
use bald_macho_patch_snapshot::{DebugName, FileRecord, MemberKind, MemberRecord, ObjectRecord, Snapshot, path_beside};
use std::os::unix::fs::FileExt as _;
use std::path::Path;

/// Optional private-body writer. A true result records all supplied pages as
/// written; the final UUID pages and signature still follow after hashing.
pub type EarlyBody<'a> = dyn Fn(&std::fs::File, &[(usize, &[u8])]) -> bool + Sync + 'a;

/// Old and new names.
pub type NamePairs = Vec<(String, String)>;

/// A complete proof. Private body writes are unpublished until signature completion.
pub struct Plan<'input> {
    pub source: std::fs::File,
    pub snapshot: Snapshot,
    pub writes: Vec<(usize, std::borrow::Cow<'input, [u8]>)>,
    pub uuid: [u8; 16],
    pub code_limit: usize,
    pub zeros: Vec<(u64, u64)>,
    /// UUID page offsets excluded from a completed private body write.
    pub prewritten: Option<(usize, usize)>,
    /// Inputs renamed by path, and archive members as `archive(member)`:
    /// incremental state also records their names.
    pub renamed: (NamePairs, NamePairs),
}

/// Retain member digests when a later general incremental patch may need
/// to identify unchanged members without using plain output coordinates.
pub fn prove<'link>(
    context: &InputContext<'link>,
    cache_path: &Path,
    output: &Path,
    changes: &ForeignChanges,
    retain_member_hashes: bool,
    early: Option<&EarlyBody<'_>>,
) -> Result<Plan<'link>, String> {
    prove_or_return(context, cache_path, output, changes, retain_member_hashes, early).map_err(|(reason, _)| reason)
}

/// As [`prove`], and a refusal returns the snapshot as it was decoded,
/// which the general placer reads too: but for one the proof refuses past
/// the changed files, which it may have renamed or signed.
pub fn prove_or_return<'link>(
    context: &InputContext<'link>,
    cache_path: &Path,
    output: &Path,
    changes: &ForeignChanges,
    retain_member_hashes: bool,
    early: Option<&EarlyBody<'_>>,
) -> Result<Plan<'link>, (String, Option<Box<Snapshot>>)> {
    let mut snapshot = bald_input_cache_io::read_regular(&path_beside(cache_path))
        .ok()
        .and_then(|bytes| Snapshot::decode(&bytes))
        .ok_or_else(|| (String::from("no patch snapshot"), None))?;
    let mut saved = bald_macho_patch_saved::Saved::default();
    let proved = prove_with(context, output, changes, (retain_member_hashes, early), &mut snapshot, &mut saved);
    proved.map_err(|reason| (reason, saved.restore(&mut snapshot).then(|| Box::new(snapshot))))
}

fn prove_with<'link>(
    context: &InputContext<'link>,
    output: &Path,
    changes: &ForeignChanges,
    (retain_member_hashes, early): (bool, Option<&EarlyBody<'_>>),
    snapshot: &mut Snapshot,
    saved: &mut bald_macho_patch_saved::Saved,
) -> Result<Plan<'link>, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!cfg!(target_os = "macos"))
        .open(output)
        .map_err(|_| String::from("the output cannot be opened"))?;
    let loaded = context.cache_read().loaded().ok_or_else(|| String::from("no relink cache"))?;
    if snapshot.generation != loaded.generation {
        return Err("the patch snapshot describes another cache generation".into());
    }
    let incoming = changes.cache.rename.as_ref().map_or(&[][..], |rename| rename.renamed.as_slice());
    let renamed = snapshot
        .input_renames(loaded.notes, loaded.notes_off, incoming)
        .ok_or("the snapshot input positions do not match the cache")?
        .paths;
    let previous: rustc_hash::FxHashMap<_, _> = renamed.iter().map(|(old, new)| (new.as_str(), old.as_str())).collect();
    let (metadata, identity) =
        bald_input_cache_io::stat_file_with_metadata(&file).ok_or_else(|| String::from("the output cannot be read"))?;
    // Retention restores the cache's validated image to a fresh inode.
    if !bald_input_cache_io::is_loaded_output(loaded, &metadata, identity, changes.cache.output_restored) {
        return Err("the output changed".into());
    }
    let image = OutputImage::read(&file).ok_or_else(|| String::from("the output is not a signed image bald wrote"))?;
    if image.uuid != snapshot.uuid {
        return Err("the patch snapshot describes another image".into());
    }
    let mut pages = Pages::new(&file, &image, changes.files.iter().all(|input| input.read_time.is_some()));
    // Debug-map object names to rewrite: archive members rustc renamed,
    // as `archive(member)` under the archive's old path.
    let mut member_renames = Vec::new();
    for changed in &changes.files {
        let original = previous.get(changed.path.as_str()).copied().unwrap_or(&changed.path);
        let index = (snapshot.files.iter())
            .position(|file| file.path == original)
            .ok_or_else(|| String::from("a changed input is not an object or archive the snapshot recorded"))?;
        let record = &mut snapshot.files[index];
        saved.save(index, record);
        patch_file(context, record, changed, &mut pages, &mut member_renames, retain_member_hashes)?;
    }
    saved.pass();
    if !renamed.is_empty() || !member_renames.is_empty() {
        rename_debug_map(&file, &image, &renamed, &member_renames, &mut snapshot.debug_map, &mut pages)?;
        for file in &mut snapshot.files {
            if let Some((_, new)) = renamed.iter().find(|(old, _)| *old == file.path) {
                file.path.clone_from(new);
            }
        }
    }
    let image::Signed { writes, uuid, zeros, prewritten, unsigned_hashes } = pages
        .sign(&image, early, &mut snapshot.unsigned_hashes)
        .ok_or_else(|| String::from("the output's signature cannot be updated"))?;
    if let Some(hashes) = unsigned_hashes {
        snapshot.unsigned_hashes = hashes;
    }
    // Byte patches and same-length renames keep every string where it was.
    if snapshot.debug_map.image == image.uuid {
        snapshot.debug_map.image = uuid;
    }
    Ok(Plan {
        source: file,
        snapshot: std::mem::take(snapshot),
        writes,
        uuid,
        code_limit: image.code_limit,
        zeros,
        prewritten,
        renamed: (renamed, member_renames),
    })
}
fn patch_file<'link>(
    context: &InputContext<'link>,
    record: &mut FileRecord,
    changed: &ChangedInput,
    pages: &mut Pages<'_, 'link>,
    member_renames: &mut Vec<(String, String)>,
    retain_member_hashes: bool,
) -> Result<(), String> {
    if !record.archive {
        let [member] = record.members.as_mut_slice() else {
            return Err("a changed object has no record".into());
        };
        return patch_member(member, &changed.path, changed.data, changed.content_hash, pages);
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
    let now_names: Vec<String> = (members.iter()).map(|member| member_name(name, member.name)).collect();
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
        // Ordinary snapshots can prove selected plain bytes against the
        // output instead of hashing a large member a second time. Keep the
        // digest for the general incremental placer, which uses it to skip
        // unchanged members even when a different member changes shape.
        let content = if !retain_member_hashes && can_omit_member_hash(&recorded.kind, member.data) {
            bald_input_fingerprint::UNKNOWN_CONTENT_HASH
        } else {
            bald_input_fingerprint::probe_hash(member.data)
        };
        patch_member(recorded, member.name, member.data, content, pages)?;
    }
    Ok(())
}

fn patch_member<'input>(
    record: &mut MemberRecord,
    name: &str,
    data: &'input [u8],
    content: u64,
    pages: &mut Pages<'_, 'input>,
) -> Result<(), String> {
    // Zero is unknown, never an equality proof, including two successive
    // ordinary archive patches whose large members were not hashed.
    if content != bald_input_fingerprint::UNKNOWN_CONTENT_HASH && content == record.content {
        return Ok(());
    }
    if bald_macho_patch_snapshot::loading::Loading::of(data) != Some(record.loading) {
        return Err("a changed input's architecture, Objective-C roots or autolink commands changed".into());
    }
    match &mut record.kind {
        MemberKind::Unlinked { symbols } => {
            // Selection reads only external names: the member stays out.
            let now = selection_symbols(name, data, None);
            if now == u64::MAX || now != *symbols {
                return Err("an archive member the link left out now defines or needs other symbols".into());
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

fn patch_object<'input>(
    record: &mut ObjectRecord,
    object: &MachoObject<'input>,
    pages: &mut Pages<'_, 'input>,
) -> Result<(), String> {
    let Some(recorded) = record.structure.filter(|_| supported(object)) else {
        return Err("a changed object is of a kind a patch cannot rewrite".into());
    };
    if structure(object) != recorded.get() || object.sections.len() != record.sections.len() {
        return Err("a changed object's symbols, relocations or section shapes changed".into());
    }
    for (section, recorded) in object.sections.iter().zip(&mut record.sections) {
        // Placed plain bytes are compared with the validated output pages.
        // Zero never proves equality: retain hashes for derived/unplaced data.
        let now = if recorded.patchable && !recorded.atoms.is_empty() { 0 } else { content(object, section) };
        if now != 0 && now == recorded.content {
            continue;
        }
        // These inputs feed generated tables even when they have no placed
        // atoms: compact unwind is consumed, frames may be pruned, and all
        // but the first Objective-C image-info record are coalesced away.
        // Their edits must run the corresponding planner and validation.
        if matches!(section.sectname.as_str(), "__compact_unwind" | "__eh_frame" | "__objc_imageinfo") {
            return Err(format!("changed {} metadata needs regenerated tables", section.sectname));
        }
        let windows_now = window_bytes(object, section);
        // A section with no placed atoms (debug info, dead code) never
        // reaches the output.
        if !recorded.atoms.is_empty() {
            let place = || format!("{}({},{})", object.name, section.segname, section.sectname);
            if !recorded.patchable {
                return Err(format!("changed bytes in {} are in a section a patch cannot rewrite", place()));
            }
            if windows_now != recorded.windows {
                return Err(format!("changed bytes in {} are under a relocation or optimization hint", place()));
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
fn copy_atom<'input>(
    bytes: &'input [u8],
    windows: &[(u64, u64)],
    atom: &bald_macho_patch_snapshot::AtomRecord,
    pages: &mut Pages<'_, 'input>,
) -> Result<(), String> {
    let end = atom.start + atom.size;
    let mut at = atom.start;
    let copy = |from: u64, to: u64, pages: &mut Pages<'_, 'input>| -> Result<(), String> {
        if from < to {
            let source = bytes
                .get(from as usize..to as usize)
                .ok_or_else(|| String::from("an atom lies outside its section"))?;
            pages
                .write_input((atom.output + from - atom.start) as usize, source)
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
        let old: rustc_hash::FxHashSet<Vec<u8>> = (renamed.iter())
            .flat_map(|(old, _)| {
                [Some(bald_input_file_name::restore(old.as_bytes()).into_owned()), resolver.resolve(old).ok()]
            })
            .flatten()
            .collect();
        Some(symbols.as_chunks::<16>().0.iter().any(|symbol| {
            let strx = u32::from_le_bytes([symbol[0], symbol[1], symbol[2], symbol[3]]) as usize;
            let name = strings.get(strx..).unwrap_or_default();
            // A path ends at its NUL, or at an archive member's '('.
            let path = &name[..(name.iter()).position(|&byte| byte == 0 || byte == b'(').unwrap_or(name.len())];
            matches!(symbol[4], N_SO | N_OSO) && old.contains(path)
        }))
    };
    names().unwrap_or(true)
}

/// Point the debug map at the renamed inputs. An `N_OSO` names each object
/// by its absolute path, an archive's as `archive(member)`; an `N_SO` names
/// an object without a DWARF source path by its name as given. A rename
/// keeps each one's length.
type NativeRenames = Vec<(Vec<u8>, Vec<u8>)>;

fn rename_debug_map(
    file: &std::fs::File,
    image: &OutputImage,
    renamed: &[(String, String)],
    member_renames: &[(String, String)],
    index: &mut bald_macho_patch_snapshot::DebugMap,
    pages: &mut Pages<'_, '_>,
) -> Result<(), String> {
    const N_SO: u8 = 0x64;
    const N_OSO: u8 = 0x66;
    let mut resolver = bald_macho_debug::OsoPathResolver::default();
    let mut resolve = |pairs: &[(String, String)]| -> Result<NativeRenames, String> {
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
    let native = |pairs: &[(String, String)]| {
        pairs
            .iter()
            .map(|(old, new)| {
                (
                    bald_input_file_name::restore(old.as_bytes()).into_owned(),
                    bald_input_file_name::restore(new.as_bytes()).into_owned(),
                )
            })
            .collect::<Vec<_>>()
    };
    let (raw_paths, raw_members) = (native(renamed), native(member_renames));
    let raw = Renames::new(&raw_paths, &raw_members);
    let longest = resolved.longest.max(raw.longest);
    let (symoff, nsyms, stroff, strsize) = image.symtab;
    let end = stroff + strsize;
    // Finding the names reads the whole symbol table and every name; later
    // patches of this image's successors read only names a rename may change.
    if index.image != image.uuid {
        let mut symbols = vec![0u8; nsyms * 16];
        file.read_exact_at(&mut symbols, symoff as u64)
            .map_err(|_| String::from("the output's symbol table cannot be read"))?;
        index.names = (symbols.as_chunks::<16>().0.iter())
            .filter(|symbol| matches!(symbol[4], N_OSO | N_SO))
            .map(|symbol| {
                let at = stroff + u32::from_le_bytes(symbol[..4].try_into().unwrap_or_default()) as usize;
                let (whole, path) = name_hashes(&name_at(pages, at, end)?);
                Some(DebugName { at: (at as u64) << 1 | u64::from(symbol[4] == N_OSO), whole, path })
            })
            .collect::<Option<_>>()
            .ok_or_else(|| String::from("the output's string table cannot be read"))?;
        index.image = image.uuid;
    }
    for entry in &mut index.names {
        let renames = if entry.at & 1 != 0 { &resolved } else { &raw };
        if !renames.may_apply(entry) {
            continue;
        }
        let at = usize::try_from(entry.at >> 1).map_err(|_| String::from("a debug-map name is out of range"))?;
        let len = (longest + 1).min(end.saturating_sub(at));
        let name = pages.peek(at, len).ok_or_else(|| String::from("the output's string table cannot be read"))?;
        for new in renames.apply(&name) {
            pages.write(at, new).ok_or_else(|| String::from("the output's string table cannot be written"))?;
            let now =
                name_at(pages, at, end).ok_or_else(|| String::from("the output's string table cannot be read"))?;
            (entry.whole, entry.path) = name_hashes(&now);
        }
    }
    Ok(())
}

/// The NUL-terminated name at `at`, short of the string table's `end`.
fn name_at(pages: &Pages<'_, '_>, at: usize, end: usize) -> Option<Vec<u8>> {
    let mut len = 256;
    loop {
        let bytes = pages.peek(at, len.min(end.saturating_sub(at)))?;
        if let Some(nul) = bytes.iter().position(|&byte| byte == 0) {
            return Some(bytes[..nul].to_vec());
        }
        if at + len >= end {
            return Some(bytes);
        }
        len *= 4;
    }
}

/// A debug-map name's hashes, as `DebugName` records them.
fn name_hashes(name: &[u8]) -> (u64, u64) {
    let path = name.iter().position(|&byte| byte == b'(').unwrap_or(name.len());
    (bald_input_fingerprint::probe_hash(name), bald_input_fingerprint::probe_hash(&name[..path]))
}

/// Old and new object names: whole archive-member names, spelled under the
/// archive's old path, and input paths.
struct Renames<'a> {
    members: rustc_hash::FxHashMap<&'a [u8], &'a [u8]>,
    paths: rustc_hash::FxHashMap<&'a [u8], &'a [u8]>,
    longest: usize,
    /// `name_hashes` of the old names, which say what `apply` may change.
    hashes: (rustc_hash::FxHashSet<u64>, rustc_hash::FxHashSet<u64>),
}

impl<'a> Renames<'a> {
    fn new(paths: &'a [(Vec<u8>, Vec<u8>)], members: &'a [(Vec<u8>, Vec<u8>)]) -> Self {
        let map = |pairs: &'a [(Vec<u8>, Vec<u8>)]| {
            (pairs.iter()).map(|(old, new)| (old.as_slice(), new.as_slice())).collect::<rustc_hash::FxHashMap<_, _>>()
        };
        Self {
            members: map(members),
            paths: map(paths),
            longest: (paths.iter().chain(members)).map(|(old, _)| old.len()).max().unwrap_or(0),
            hashes: (
                members.iter().map(|(old, _)| bald_input_fingerprint::probe_hash(old)).collect(),
                paths.iter().map(|(old, _)| bald_input_fingerprint::probe_hash(old)).collect(),
            ),
        }
    }

    /// Whether `apply` may change the name `name` records: a whole member
    /// name or a path one of the renames spells.
    fn may_apply(&self, name: &DebugName) -> bool {
        self.hashes.0.contains(&name.whole) || self.hashes.1.contains(&name.path)
    }

    /// What to write over the start of `name` (read up to its NUL), in
    /// order: a renamed member's whole name, then a renamed path, which ends
    /// at the string's end or at an archive member's '('.
    fn apply(&self, name: &[u8]) -> impl Iterator<Item = &'a [u8]> {
        let whole = name.iter().position(|&byte| byte == 0).unwrap_or(name.len());
        let path = (name.iter()).position(|&byte| byte == 0 || byte == b'(').unwrap_or(name.len());
        (self.members.get(&name[..whole]).copied().into_iter()).chain(self.paths.get(&name[..path]).copied())
    }
}

#[cfg(test)]
mod tests;
