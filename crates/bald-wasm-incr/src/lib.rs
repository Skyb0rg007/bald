//! Patch a WebAssembly output in place when only function bodies and data
//! payloads changed (`crates/bald-wasm/README.md`, "Relinks").
use bald_wasm_incr_state::stamp::OutputStamp;
mod build_id;
mod map;
mod reflow;

use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_cache_state::CacheCommit;
use bald_input_load::InputContext;
use bald_wasm_incr_fingerprint::{
    code_relocations, content, definitions, padded, slot, structure_for, windows,
};
use bald_wasm_incr_snapshot::{
    ChunkRecord, CodeRecord, FileKind, FileRecord, MemberKind, MemberRecord, ObjectRecord, Place,
    Snapshot, path_beside,
};
use bald_wasm_object::object::{Chunk, Object, Reloc};
use bald_wasm_options::Options;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

/// Output bytes to write: (file offset, bytes).
type Writes = Vec<(u64, Vec<u8>)>;

/// Patch the output for `changes` and commit the cache, or say why the
/// link must run in full. Nothing is written unless every change is proven.
/// A supplied map must describe the old output; CODE reflow returns its update.
pub fn patch(
    context: &InputContext<'_>,
    cache: CacheCommit<'_>,
    opts: &Options,
    changes: &ForeignChanges,
    map: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, bald_relink_reason::Decline> {
    let cache_path = cache
        .cache_path()
        .ok_or_else(|| String::from("no relink cache"))?;
    let snapshot_path = path_beside(cache_path);
    let mut snapshot = bald_input_cache_io::read_regular(&snapshot_path)
        .ok()
        .and_then(|bytes| Snapshot::decode(&bytes))
        .ok_or_else(|| String::from("no patch snapshot"))?;
    shared_output(&opts.output)?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&opts.output)
        .map_err(|_| String::from("the output cannot be opened"))?;
    let identity = bald_input_cache_io::stat_file(&file)
        .zip(file.metadata().ok())
        .map(|(identity, metadata)| OutputStamp::of(&metadata, identity))
        .ok_or_else(|| String::from("the output cannot be read"))?;
    if identity != snapshot.output {
        return Err("the patch snapshot describes another output".into());
    }
    let mut writes = Writes::new();
    let mut bodies = std::collections::BTreeMap::new();
    let mut fields = bald_wasm_incr_reframe::Fields::new();
    let mut patch = Patch {
        opts,
        output: &mut file,
        size: identity.identity.size,
        writes: &mut writes,
        bodies: &mut bodies,
        fields: &mut fields,
        offsets: &mut snapshot.offsets,
    };
    for changed in &changes.files {
        let mut found = false;
        for record in (snapshot.files.iter_mut()).filter(|file| file.path == changed.cache_path) {
            found = true;
            patch_file(context, &mut patch, record, changed)?;
        }
        if !found {
            return Err("a changed input is not one the snapshot recorded".into());
        }
    }
    let reframed = reflow::finish(
        &mut file,
        &mut snapshot,
        bodies,
        &mut writes,
        fields,
        opts,
        map,
    )?;
    let output_size = reframed.size;
    if writes
        .iter()
        .any(|(at, bytes)| at.saturating_add(bytes.len() as u64) > output_size)
    {
        return Err("a patch lies outside the output".into());
    }
    // A `-r` output carries its build ID last too, hashed over the whole
    // image like a final link's; `refresh` checks the recorded section.
    if let Some(id) = &opts.build_id {
        build_id::refresh(id, &mut file, &mut writes, output_size)?;
    }
    write_staged(&opts.output, file, &writes, output_size)?;
    let dirty: Vec<_> = (writes.iter())
        .map(|(at, bytes)| *at as usize..*at as usize + bytes.len())
        .collect();
    bald_fast_relink_commit::commit_foreign(cache, changes, &dirty);
    // The snapshot names the output as the commit left it.
    match bald_input_cache_io::stat_path(&opts.output) {
        Some((metadata, identity)) => {
            snapshot.output = OutputStamp::of(&metadata, identity);
            if snapshot.save(&snapshot_path).is_none() {
                let _ = std::fs::remove_file(&snapshot_path);
            }
        }
        None => {
            let _ = std::fs::remove_file(&snapshot_path);
        }
    }
    Ok(reframed.map)
}

/// Write the proven patch into the output, then publish and stamp it. The
/// output is staged at its working file first (see `bald_output_stage`), so
/// a patch interrupted outright leaves no torn file at `path`; a failed one
/// rolls back, removing the working file, and the fallback full link writes
/// a fresh output.
fn write_staged(
    path: &std::path::Path,
    mut file: std::fs::File,
    writes: &Writes,
    size: u64,
) -> Result<(), String> {
    let transaction = bald_output_io::OutputTransaction::default();
    bald_output_io::stage_for_patch(
        path,
        &file,
        &transaction,
        // Created as wasm-ld creates it: see `bald_wasm_output::temporary`.
        bald_output_io::OutputMode::Executable,
    )
    .map_err(|error| format!("the output cannot be staged: {error}"))?;
    writes
        .iter()
        .try_for_each(|(at, bytes)| {
            file.seek(SeekFrom::Start(*at))
                .and_then(|_| file.write_all(bytes))
        })
        .map_err(|_| String::from("the output cannot be written"))?;
    file.set_len(size)
        .map_err(|_| String::from("the output cannot be resized"))?;
    drop(file);
    transaction
        .commit()
        .map_err(|failure| format!("the output cannot be published: {}", failure.error))?;
    bald_input_cache_io::touch_modified(path)
        .map_err(|_| String::from("the output cannot be touched"))
}

/// What patching reads and accumulates: the old output, and the writes.
struct Patch<'a> {
    opts: &'a Options,
    output: &'a mut std::fs::File,
    size: u64,
    writes: &'a mut Writes,
    bodies: &'a mut std::collections::BTreeMap<u64, Vec<u8>>,
    fields: &'a mut bald_wasm_incr_reframe::Fields,
    offsets: &'a mut Vec<bald_wasm_incr_state::offsets::Reference>,
}

impl Patch<'_> {
    /// `len` bytes of the old output at `at`.
    fn read(&mut self, at: u64, len: usize) -> Result<Vec<u8>, String> {
        if at.saturating_add(len as u64) > self.size {
            return Err("a recorded field lies outside the output".into());
        }
        let mut bytes = vec![0; len];
        self.output
            .seek(SeekFrom::Start(at))
            .and_then(|_| self.output.read_exact(&mut bytes))
            .map_err(|_| String::from("the output cannot be read"))?;
        Ok(bytes)
    }
}

fn patch_file(
    context: &InputContext<'_>,
    patch: &mut Patch<'_>,
    record: &mut FileRecord,
    changed: &ChangedInput,
) -> Result<(), String> {
    match record.kind {
        FileKind::Opaque => Err(
            "a changed input is a library, stub list or thin archive, or was given twice".into(),
        ),
        FileKind::Object => {
            let [member] = record.members.as_mut_slice() else {
                return Err("a changed object has no record".into());
            };
            patch_member(patch, member, &changed.path, changed.data)
        }
        FileKind::Archive => {
            if !changed.data.starts_with(bald_ar::ARCHIVE_MAGIC) {
                return Err("a changed archive is no longer an archive".into());
            }
            // The link named members for its whole life; so does this.
            let name: &'static str = Box::leak(changed.path.clone().into_boxed_str());
            let members = bald_input_archive::parse_archive_with_unique_names_serial(
                context,
                name,
                changed.data,
                false,
            )
            .map_err(|_| String::from("a changed archive does not parse"))?;
            if members.len() != record.members.len() {
                return Err("a changed archive gained or lost members".into());
            }
            for (member, recorded) in members.iter().zip(&mut record.members) {
                // Members are named with their offset; an earlier member
                // changing size moves a member without renaming it.
                if member_name(name, member.name) != member_name(name, &recorded.name) {
                    return Err("a changed archive's members were renamed or reordered".into());
                }
                patch_member(patch, recorded, member.name, member.data)?;
            }
            Ok(())
        }
    }
}

/// A member's name within `archive`, without the offset its unique name
/// (`archive(at OFFSET:member)`) carries.
fn member_name<'n>(archive: &str, unique: &'n str) -> &'n str {
    unique
        .strip_prefix(archive)
        .and_then(|rest| rest.strip_prefix("(at "))
        .and_then(|rest| rest.split_once(':'))
        .filter(|(offset, _)| offset.bytes().all(|b| b.is_ascii_digit()))
        .map_or(unique, |(_, member)| member)
}

fn patch_member(
    patch: &mut Patch<'_>,
    record: &mut MemberRecord,
    name: &str,
    data: &[u8],
) -> Result<(), String> {
    // A loose object records no hash: the cache named it as changed.
    let now = if record.content == 0 {
        0
    } else {
        bald_input_fingerprint::probe_hash(data)
    };
    if now != 0 && now == record.content {
        return Ok(());
    }
    match &mut record.kind {
        MemberKind::Unlinked {
            definitions: recorded,
        } => {
            if definitions(name, data) != *recorded || *recorded == u64::MAX {
                return Err("an input the link left out now defines other symbols".into());
            }
        }
        MemberKind::Linked(object) => {
            let parsed = bald_wasm_parse::parse::parse_for_link(patch.opts, name.to_owned(), data)
                .map_err(|_| String::from("a changed object does not parse"))?;
            patch_object(patch, object, &parsed)?;
        }
    }
    record.content = now;
    Ok(())
}

fn patch_object(
    patch: &mut Patch<'_>,
    record: &mut ObjectRecord,
    object: &Object<'_>,
) -> Result<(), String> {
    if record.structure == 0 {
        return Err("a changed object is of a kind a patch cannot rewrite".into());
    }
    if structure_for(object, patch.opts) != record.structure
        || object.code.len() != record.code.len()
        || object.data.len() != record.data.len()
    {
        return Err("a changed object's symbols, relocations or data sizes changed".into());
    }
    let padded = padded(object, patch.opts.incremental && !patch.opts.relocatable);
    for (index, (chunk, recorded)) in object.code.iter().zip(&mut record.code).enumerate() {
        patch_code(
            patch,
            object,
            index,
            chunk,
            recorded,
            &record.segments,
            padded,
        )?;
    }
    for (index, (chunk, recorded)) in object.data.iter().zip(&mut record.data).enumerate() {
        patch_chunk(patch, object, index, chunk, recorded)?;
    }
    Ok(())
}

/// Rewrite a function's span in the output: its new bytes, `nop`s up to
/// its span before the closing `end`, and each relocated field's old output
/// bytes moved to where the field now is. Wasm code relocations do not
/// depend on their position, so what the link wrote for one still holds.
fn patch_code(
    patch: &mut Patch<'_>,
    object: &Object<'_>,
    index: usize,
    chunk: &Chunk<'_>,
    recorded: &mut CodeRecord,
    segments: &bald_wasm_incr_state::segments::Plan,
    padded: bool,
) -> Result<(), String> {
    let output = match recorded.chunk.place {
        Place::Dead => {
            if bald_wasm_incr_fingerprint::direct_call_relocations(object, chunk)
                != recorded.relocations
            {
                return Err("a collected function's direct-call relocations changed".into());
            }
            return Ok(());
        }
        Place::Fixed if content(object, chunk) == recorded.chunk.content => return Ok(()),
        Place::Fixed => {
            return Err(format!(
                "changed code in {} is rewritten by the link, not copied",
                object.name
            ));
        }
        Place::At(output) => output,
    };
    let (rewritten, location) = segments
        .rewrite(object, index, chunk.bytes)
        .map_err(|e| e.to_string())?;
    let start = patch.offsets.partition_point(|r| r.body < output);
    let end = patch.offsets.partition_point(|r| r.body <= output);
    for reference in &mut patch.offsets[start..end] {
        if reference.addend < 0 {
            reference.delta = reference.addend;
            continue;
        }
        reference.delta = i64::try_from(
            location
                .address(reference.addend)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|_| "function addend overflow")?;
    }
    let bytes = rewritten.as_ref();
    let len = bytes.len() as u64;
    let span = if padded { slot(len) } else { len };
    let moved: Vec<_> = object.relocs(chunk).iter().collect();
    if code_relocations(object, index, chunk) != recorded.relocations
        || moved.len() != recorded.offsets.len()
    {
        return Err(format!(
            "a function's relocations in {} changed",
            object.name
        ));
    }
    let span = usize::try_from(span).map_err(|_| String::from("a span is too large"))?;
    let mut body = vec![0x01; span];
    let (head, end) = bytes.split_at(bytes.len().saturating_sub(1));
    if end != [0x0b] {
        return Err(format!("a function in {} does not end", object.name));
    }
    body[..head.len()].copy_from_slice(head);
    body[span - 1] = 0x0b;
    let current_offsets: Vec<u32> = moved
        .iter()
        .map(|r| {
            location
                .address(r.offset as i64)
                .and_then(|n| u32::try_from(n).map_err(Into::into))
        })
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for ((relocation, &old), &current) in moved.iter().zip(&recorded.offsets).zip(&current_offsets)
    {
        patch
            .fields
            .insert(output + u64::from(old), (output, u64::from(current)));
        if patch.opts.relocatable && relocation.preserves_partial_field() {
            continue;
        }
        let width = Reloc::width_for(relocation.kind);
        let field = patch.read(output + u64::from(old), width)?;
        body.get_mut(current as usize..current as usize + width)
            .ok_or_else(|| String::from("a relocation lies outside its function"))?
            .copy_from_slice(&field);
    }
    recorded.offsets = current_offsets;
    if patch.bodies.insert(output, body).is_some() {
        return Err("ambiguous function placement".into());
    }
    Ok(())
}

/// Copy a changed chunk's bytes into place, leaving each relocated field's
/// output bytes: those hold what the link made of the relocation, which is
/// unchanged.
fn patch_chunk(
    patch: &mut Patch<'_>,
    object: &Object<'_>,
    index: usize,
    chunk: &bald_wasm_object::object::Chunk<'_>,
    recorded: &mut ChunkRecord,
) -> Result<(), String> {
    match recorded.place {
        Place::Dead => {}
        Place::Fixed => {
            if content(object, chunk) != recorded.content {
                return Err(format!(
                    "changed bytes in {} are in a chunk a patch cannot rewrite",
                    object.name
                ));
            }
        }
        Place::At(output) => {
            let bytes = chunk.bytes;
            let ranges = windows(object, chunk, patch.opts.relocatable);
            // A newly zero-filled BSS contribution can remove a segment and
            // change the generated initializer and every later passive index.
            // Test the bytes a patch would actually leave, including retained
            // relocation fields, before accepting the old segment plan.
            if !patch.opts.relocatable
                && !patch.opts.emit_relocs
                && !bytes.is_empty()
                && !chunk.tls
                && !object.runtime_data(index)
                && object.data_names[index].starts_with(".bss")
            {
                let mut at = 0;
                let mut zero = true;
                for &(start, end) in &ranges {
                    zero &= bytes[at..start].iter().all(|&b| b == 0);
                    if !zero {
                        break;
                    }
                    zero &= patch
                        .read(output + start as u64, end - start)?
                        .iter()
                        .all(|&b| b == 0);
                    at = end;
                }
                if zero && bytes[at..].iter().all(|&b| b == 0) {
                    return Err("a data contribution becomes zero-fill BSS".into());
                }
            }
            let mut at = 0;
            for (start, end) in ranges {
                if start > at {
                    patch
                        .writes
                        .push((output + at as u64, bytes[at..start].to_vec()));
                }
                at = at.max(end);
            }
            if at < bytes.len() {
                patch
                    .writes
                    .push((output + at as u64, bytes[at..].to_vec()));
            }
        }
    }
    Ok(())
}

/// After a null link moved the output's timestamp: the snapshot follows it,
/// if it described the output as it was (`before`).
pub fn follow_null(cache: CacheCommit<'_>, output: &std::path::Path, before: OutputStamp) {
    let Some(cache_path) = cache.cache_path() else {
        return;
    };
    let path = path_beside(cache_path);
    match bald_input_cache_io::stat_path(output) {
        Some((metadata, after)) => {
            bald_wasm_incr_snapshot::follow(&path, before, OutputStamp::of(&metadata, after))
        }
        None => {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// A patch writes the output in place, where a full link replaces it. Where
/// the file is also reachable some other way — a symlink to it, or other
/// hard links — writing in place would change those too, so the link runs
/// in full.
fn shared_output(output: &std::path::Path) -> Result<(), String> {
    let metadata =
        std::fs::symlink_metadata(output).map_err(|_| String::from("the output cannot be read"))?;
    if metadata.file_type().is_symlink() {
        return Err("the output is a symlink".into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&metadata) > 1 {
        return Err("the output has other hard links".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_name::MetadataIdentity;

    fn output(name: &str) -> (std::path::PathBuf, MetadataIdentity) {
        let path =
            std::env::temp_dir().join(format!("bald-wasm-patch-{name}-{}", std::process::id()));
        std::fs::write(&path, b"\0asm-old-bytes").unwrap();
        // With the mode a full link creates it with, which a patch requires.
        #[cfg(unix)]
        std::fs::set_permissions(
            &path,
            std::os::unix::fs::PermissionsExt::from_mode(bald_output_stage::output_mode(true)),
        )
        .unwrap();
        let identity = bald_input_cache_io::stat_path(&path).unwrap().1;
        (path, identity)
    }

    #[test]
    fn a_patch_that_cannot_be_written_leaves_no_output() {
        let (path, _) = output("refused");
        // A descriptor that refuses writes fails the patch partway.
        let file = std::fs::File::open(&path).unwrap();
        let writes = vec![(5, b"new".to_vec())];
        // Staged, then refused at the first write.
        assert_eq!(
            write_staged(&path, file, &writes, b"\0asm-new-bytes".len() as u64),
            Err(String::from("the output cannot be written"))
        );
        // The output's storage was reused: no output, and no working file.
        assert!(!path.exists());
        let working = bald_output_stage::working_path_of(&path, std::process::id());
        assert!(!working.unwrap().exists());
    }

    #[test]
    fn a_written_patch_keeps_the_output() {
        let (path, _) = output("written");
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let writes = vec![(5, b"new".to_vec())];
        write_staged(&path, file, &writes, b"\0asm-new-bytes".len() as u64).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"\0asm-new-bytes");
        std::fs::remove_file(&path).unwrap();
    }
}
