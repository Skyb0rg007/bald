//! A patch of objects where an earlier patch put them.
//!
//! An object a patch laid out again is not where the full link's records
//! say, so no patch in place is made of it; and laying it out once more
//! asks everything of the image that the first time did. An edit that
//! only changes bytes of its code and data
//! ([`bald_elf_replace_quiet::signature`]) asks nothing: the object's
//! sections are where the state says, as large as they were, and what a
//! link writes of them is those bytes with the same fields relocated to
//! the same values. So the new bytes are written between the fields, and
//! the image is otherwise the one it was.
use bald_elf_replace_image::Image;
use bald_elf_replace_old::Input;
use bald_elf_replace_state::State;
use bald_fast_relink_plan::ForeignChanges;
use bald_input_cache_state::CacheCommit;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

/// The writes of such a patch, and the state after it.
pub struct Plan<'a> {
    /// Each run of bytes, by its place in the file.
    writes: Vec<(usize, &'a [u8])>,
    /// The sections they are in: what of the file changes.
    dirty: Vec<std::ops::Range<usize>>,
    /// The objects' new hashes, by their places in the state.
    hashes: Vec<(usize, u64)>,
    /// The image's length and build ID before the patch, and where the ID is.
    identity: Option<(usize, Vec<u8>, std::ops::Range<usize>)>,
}

/// The patch of `inputs`, if each is an object the `state` records as laid
/// out again whose edit is a quiet one. `folded` says the link folds
/// identical code, which bytes decide.
pub fn plan<'a>(image: &Image<'_>, state: Option<&State>, inputs: &[Input<'a>], folded: bool) -> Option<Plan<'a>> {
    // (After a name changed objects, what each object's storage is takes
    // the proof a patch that lays out makes.)
    let state = state.filter(|state| !folded && !inputs.is_empty() && !state.shared_ownership)?;
    let (mut writes, mut dirty) = (Vec::new(), Vec::new());
    let mut hashes = Vec::new();
    // (A signature is of all an object's bytes: each on a core of its own.)
    let records: FxHashMap<&str, usize> =
        state.objects.iter().enumerate().map(|(at, object)| (object.key.as_str(), at)).collect();
    let quiet = |input: &Input<'a>| {
        let at = *records.get(input.key.as_str())?;
        let record = &state.objects[at];
        let signature = bald_elf_replace_quiet::signature(input.data).filter(|now| now.hash == record.quiet)?;
        record.present.is_none().then_some((at, signature))
    };
    let signatures: Option<Vec<_>> = inputs.par_iter().map(quiet).collect();
    for (input, (at, signature)) in inputs.iter().zip(signatures?) {
        let record = &state.objects[at];
        let elf = bald_elf_replace_elf::Elf::parse(input.data)?;
        for (index, windows) in signature.sections {
            let placed = |&&(section, _): &&(u32, u64)| section as usize == index;
            // A section the image does not have (one nothing uses, or
            // another object's copy of an inline function) is not written.
            let Some(&(_, address)) = record.placed.iter().find(placed) else { continue };
            let bytes: &'a [u8] = elf.bytes(index)?;
            let Some(last) = bytes.len().checked_sub(1) else { continue };
            // One a patch placed is within the file's loaded bytes.
            let offset = usize::try_from(image.elf.offset_of(address)?).ok()?;
            if image.elf.offset_of(address.checked_add(last as u64)?)? != (offset + last) as u64 {
                return None;
            }
            let ends = windows.iter().map(|&(start, _)| start).chain([bytes.len()]);
            let starts = std::iter::once(0).chain(windows.iter().map(|&(_, end)| end));
            for (start, end) in starts.zip(ends).filter(|(start, end)| start < end) {
                writes.push((offset + start, bytes.get(start..end)?));
            }
            dirty.push(offset..offset + bytes.len());
        }
        hashes.push((at, input.hash));
    }
    let identity = image.elf.find(b".note.gnu.build-id").and_then(|index| {
        let note = usize::try_from(image.elf.sections[index].offset).ok()?;
        let (name, len) = (
            bald_elf_replace_elf::u32_at(image.elf.data, note)?,
            bald_elf_replace_elf::u32_at(image.elf.data, note + 4)?,
        );
        let at = note + 12 + name.div_ceil(4) as usize * 4;
        Some((image.elf.data.len(), image.elf.data.get(at..at + len as usize)?.to_vec(), at..at + len as usize))
    });
    Some(Plan { writes, dirty, hashes, identity })
}

impl Plan<'_> {
    /// Write the patch to the output `file` at `output` and commit it, as
    /// a re-placing patch is, with `state` (the one the plan was made of)
    /// as it then is: the output's mapping is the caller's to have dropped.
    /// An error leaves the link to run in full.
    pub fn apply(
        self,
        mut state: State,
        (file, output, transaction): (&std::fs::File, &std::path::Path, &bald_output_io::OutputTransaction),
        (cache, changes): (CacheCommit<'_>, &ForeignChanges),
        timer: &mut bald_timing::Timer,
    ) -> Result<(), String> {
        timer.phase("replace-plan");
        let read = cache.read();
        let (loaded, cache_path) = read.loaded().zip(read.cache_path()).ok_or("the cache is unreadable")?;
        bald_output_io::stage_for_patch(output, file, transaction, bald_output_io::OutputMode::Executable)
            .map_err(|error| error.to_string())?;
        let mut dirty = self.dirty;
        let mut write = || -> std::io::Result<()> {
            // SAFETY: the staged output this process alone writes.
            let mut map = unsafe { memmap2::MmapMut::map_mut(file) }?;
            for &(at, bytes) in &self.writes {
                map.get_mut(at..at + bytes.len()).ok_or(std::io::ErrorKind::UnexpectedEof)?.copy_from_slice(bytes);
            }
            let Some((size, id, field)) = self.identity.as_ref().filter(|_| loaded.bid_kind != 2) else {
                return Ok(());
            };
            map[field.clone()].fill(0);
            let digest = match bald_build_id_ledger::covers(field.len()) {
                true => bald_build_id_ledger::patched(cache_path, &map, (*size, id), field.clone(), &dirty),
                false => bald_output_patch::build_id_bytes(&map, field.len()),
            };
            map[field.clone()].copy_from_slice(&digest);
            dirty.push(field.clone());
            Ok(())
        };
        for &(at, hash) in &self.hashes {
            state.objects[at].hash = hash;
        }
        // (A large program's state is 15 MB: written while the output is.)
        let (written, stated) = std::thread::scope(|scope| {
            let staging = scope.spawn(|| state.stage(cache_path));
            (write(), staging.join().unwrap_or(false))
        });
        if written.is_err() || transaction.publish().is_err() {
            let _ = (transaction.discard(output), State::staged(cache_path, false));
            return Err("the patched output could not be written".into());
        }
        timer.phase("replace-write");
        bald_fast_relink_commit::commit_foreign(cache, changes, &dirty);
        State::staged(cache_path, stated);
        bald_input_cache_state::set_recent_fast_relink_best_effort(cache, true);
        timer.phase("replace-link");
        Ok(())
    }
}
