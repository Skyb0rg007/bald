//! Persistent ELF resolution shards, independent of instruction/data bytes.
//! The proof includes names, symbol metadata, file order and COMDAT decisions.
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolValue};
use bald_parallel_write::SharedMut;
use bald_relink_reuse::{Key, Session};
use bald_resolve_shard_state::{
    ShardGlobalId, ShardOut, ShardedGlobalId, UnrebasedPositionalHistory,
};
use bald_resolve_types::{
    Definition, FileOccurrences, Global, OccName, Shard, ShardEntry, StrongReference,
    WrappedOccurrence, name_confirm,
};

/// Rebuilding empty shards, or one heavily repeated name, costs less than
/// proving and loading a serialized table with one slot per occurrence.
pub fn reuse_key(
    session: Option<&Session>,
    files: &[FileRef<'_>],
    per_file: &[FileOccurrences<'_>],
    wrapped: &[Vec<WrappedOccurrence<'_>>],
    discarded: &[Option<Vec<bool>>],
    shard: usize,
    options: [bool; 3],
) -> Option<[u8; 16]> {
    session?;
    let count: usize = per_file
        .iter()
        .map(|(_, off)| (off[shard + 1] - off[shard]) as usize)
        .sum();
    let confirmations = per_file.iter().enumerate().flat_map(|(file, (occs, off))| {
        occs[off[shard] as usize..off[shard + 1] as usize]
            .iter()
            .map(move |occ| match occ.name() {
                OccName::Wrapped { index } => wrapped[file][index].confirm,
                OccName::Original { confirm, .. } => confirm,
            })
    });
    worthwhile(count, confirmations)
        .then(|| key(files, per_file, wrapped, discarded, shard, options))
}
fn worthwhile(count: usize, mut confirmations: impl Iterator<Item = u64>) -> bool {
    if count == 0 {
        return false;
    }
    if count < 64 {
        return true;
    }
    let first = confirmations.next();
    confirmations.any(|next| Some(next) != first)
}

pub fn key(
    files: &[FileRef<'_>],
    per_file: &[FileOccurrences<'_>],
    wrapped: &[Vec<WrappedOccurrence<'_>>],
    discarded: &[Option<Vec<bool>>],
    shard: usize,
    options: [bool; 3],
) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"elf-resolution-shard-v7");
    key.word(shard as u64);
    for option in options {
        key.word(option as u64);
    }
    for (file, (object, (occs, offsets))) in files.iter().zip(per_file).enumerate() {
        // File identities matter for diagnostics and first-of-equal precedence.
        key.bytes(object.name.as_bytes());
        key.word(object.origin.extraction_order() as u64);
        key.word(object.first_global as u64);
        let shard_occs = &occs[offsets[shard] as usize..offsets[shard + 1] as usize];
        key.word(shard_occs.len() as u64);
        for occ in shard_occs {
            key.word(occ.sym as u64);
            let sym = &object.symbols[occ.sym as usize];
            key.bytes(&sym.st_name.to_le_bytes());
            key.word(sym.st_info as u64);
            key.word(sym.st_other as u64);
            key.word(sym.st_shndx as u64);
            key.word(sym.st_value);
            key.word(sym.st_size);
            let name = match occ.name() {
                OccName::Wrapped { index } => wrapped[file][index].name,
                OccName::Original { .. } => object.sym_name(sym),
            };
            key.bytes(name);
            let section = object.sym_real_section(occ.sym as usize);
            key.optional(section.map(|s| s.index() as u64));
            key.optional(section.map(|s| object.sections[s.index()].sh_flags));
            key.word(
                section.is_some_and(|s| discarded[file].as_ref().is_some_and(|m| m[s.index()]))
                    as u64,
            );
        }
    }
    key.finish()
}
fn word(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_le_bytes());
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    word(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}
struct Read<'a>(&'a [u8]);
impl<'a> Read<'a> {
    fn word(&mut self) -> Option<u64> {
        let (a, b) = self.0.split_at_checked(8)?;
        self.0 = b;
        Some(u64::from_le_bytes(a.try_into().ok()?))
    }
    fn blob(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.word()?).ok()?;
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn index(&mut self, limit: usize) -> Option<usize> {
        let n = usize::try_from(self.word()?).ok()?;
        (n < limit).then_some(n)
    }
    fn list(&mut self, limit: usize) -> Option<Vec<u32>> {
        let count = usize::try_from(self.word()?).ok()?;
        if count > self.0.len() / 8 {
            return None;
        }
        (0..count)
            .map(|_| u32::try_from(self.index(limit)?).ok())
            .collect()
    }
}
pub fn record(
    session: &Session,
    key: [u8; 16],
    shard: usize,
    state: &ShardOut<'_>,
    per_file: &[FileOccurrences<'_>],
    slots: &[(SharedMut<'_, ShardedGlobalId>, usize)],
) {
    // Failed shards are never cached: their diagnostics must be regenerated.
    if !state.errors.is_empty() {
        return;
    }
    let mut bytes = Vec::new();
    word(&mut bytes, state.globals.len() as u64);
    for g in &state.globals {
        debug_assert!(!g.version_alias, "version folding follows shard caching");
        blob(&mut bytes, g.name);
        match g.def {
            Definition::Section(s) => {
                word(&mut bytes, 0);
                word(&mut bytes, s.file.index() as u64);
                word(&mut bytes, s.sym.index() as u64);
            }
            Definition::Common { size, align } => {
                word(&mut bytes, 1);
                word(&mut bytes, size);
                word(&mut bytes, align);
            }
            Definition::WeakUndef => {
                word(&mut bytes, 2);
            }
            _ => return,
        }
        // Mid-resolution values are zero. A nonzero one belongs to another phase.
        if g.value.get() != Some(0) {
            return;
        }
        for value in [g.rank, g.undef_type, g.visibility, g.tls] {
            word(&mut bytes, value as u64);
        }
        word(
            &mut bytes,
            u64::from(g.lost_copy == bald_resolve_types::LostCopy::Weak)
                | (u64::from(g.variant_cc) << 1)
                | (u64::from(g.lost_copy != bald_resolve_types::LostCopy::None) << 2)
                | (u64::from(g.unique.encode()) << 3),
        );
        match g.strong_ref {
            None => word(&mut bytes, 0),
            Some(StrongReference::File(f)) => {
                word(&mut bytes, 1);
                word(&mut bytes, f.index() as u64);
            }
            Some(StrongReference::Forced) => word(&mut bytes, 2),
        }
    }
    word(&mut bytes, state.saw_common as u64);
    for list in [&state.undefined, &state.tls_candidates] {
        word(&mut bytes, list.len() as u64);
        for &n in list {
            word(&mut bytes, n as u64);
        }
    }
    word(&mut bytes, state.positional_history.len() as u64);
    for &h in &state.positional_history {
        match h {
            UnrebasedPositionalHistory::Demand { global, file } => {
                word(&mut bytes, 0);
                word(&mut bytes, global.get() as u64);
                word(&mut bytes, file.index() as u64);
            }
            UnrebasedPositionalHistory::WeakDefinition { global, file } => {
                word(&mut bytes, 1);
                word(&mut bytes, global.get() as u64);
                word(&mut bytes, file.index() as u64);
            }
            UnrebasedPositionalHistory::CommonDefinition { global } => {
                word(&mut bytes, 2);
                word(&mut bytes, global.get() as u64);
            }
        }
    }
    for ((occs, offsets), (slot, fg)) in per_file.iter().zip(slots) {
        // SAFETY: the resolving worker has completed every slot of this shard.
        let values = unsafe { slot.as_mut_slice() };
        for occ in &occs[offsets[shard] as usize..offsets[shard + 1] as usize] {
            word(
                &mut bytes,
                values[occ.sym as usize - fg].local().get() as u64,
            );
        }
    }
    session.record(key, &bytes);
}
pub fn load<'link>(
    session: &Session,
    key: [u8; 16],
    shard: usize,
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    per_file: &[FileOccurrences<'link>],
    slots: &[(SharedMut<'_, ShardedGlobalId>, usize)],
) -> Option<ShardOut<'link>> {
    let bytes = session.probe(key)?;
    let mut r = Read(&bytes);
    let count = usize::try_from(r.word()?).ok()?;
    if count > bytes.len() / 56 {
        return None;
    }
    let mut globals = Vec::with_capacity(count);
    let mut map = Shard::with_capacity_in(count, ArenaAlloc::new(storage));
    for index in 0..count {
        let name_bytes = r.blob()?;
        let name = storage.with_arena(|arena| &*arena.copy_slice(name_bytes));
        let def = match r.word()? {
            0 => {
                let f = r.index(files.len())?;
                let s = r.index(files[f].symbols.len())?;
                Definition::Section(InputSymbolId::from_usize_unchecked(f, s))
            }
            1 => Definition::Common {
                size: r.word()?,
                align: r.word()?,
            },
            2 => Definition::WeakUndef,
            _ => return None,
        };
        let mut byte = || u8::try_from(r.word()?).ok();
        let rank = byte()?;
        let undef_type = byte()?;
        let visibility = byte()?;
        let tls = byte()?;
        let attributes = u16::try_from(r.word()?).ok()?;
        let lost_copy = if attributes & 1 != 0 {
            bald_resolve_types::LostCopy::Weak
        } else if attributes & 4 != 0 {
            bald_resolve_types::LostCopy::Strong
        } else {
            bald_resolve_types::LostCopy::None
        };
        let unique = bald_resolve_types::UniqueState::decode(u8::try_from(attributes >> 3).ok()?);
        if (unique == bald_resolve_types::UniqueState::SELECTED
            && (rank != bald_resolve_types::RANK_WEAK || !matches!(def, Definition::Section(_))))
            || unique.lost_file().is_some_and(|file| file >= files.len())
            || (unique.is_lost()
                && !matches!(
                    rank,
                    bald_resolve_types::RANK_WEAK | bald_resolve_types::RANK_COMMON
                ))
        {
            return None;
        }
        let strong_ref = match r.word()? {
            0 => None,
            1 => Some(StrongReference::File(FileId::from_usize_unchecked(
                r.index(files.len())?,
            ))),
            2 => Some(StrongReference::Forced),
            _ => return None,
        };
        let confirm = name_confirm(storage.name_hash().keys(), name);
        map.insert_unique(
            confirm,
            ShardEntry::new(confirm, name.len() as u32, index as u32),
            |e| e.table_hash(),
        );
        globals.push(Global {
            name,
            def,
            value: SymbolValue::ZERO,
            rank,
            strong_ref,
            undef_type,
            visibility,
            tls,
            lost_copy,
            variant_cc: attributes & 2 != 0,
            unique,
            // Shards are retained before version folding.
            version_alias: false,
        });
    }
    let saw_common = r.word()? != 0;
    let undefined = r.list(count)?;
    let tls_candidates = r.list(count)?;
    let n = usize::try_from(r.word()?).ok()?;
    if n > r.0.len() / 16 {
        return None;
    }
    let mut positional_history = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = r.word()?;
        let global = ShardGlobalId::from_usize_unchecked(r.index(count)?);
        positional_history.push(match kind {
            0 => UnrebasedPositionalHistory::Demand {
                global,
                file: FileId::from_usize_unchecked(r.index(files.len())?),
            },
            1 => UnrebasedPositionalHistory::WeakDefinition {
                global,
                file: FileId::from_usize_unchecked(r.index(files.len())?),
            },
            2 => UnrebasedPositionalHistory::CommonDefinition { global },
            _ => return None,
        });
    }
    let mut pending = Vec::new();
    for (file, (occs, offsets)) in per_file.iter().enumerate() {
        for occ in &occs[offsets[shard] as usize..offsets[shard + 1] as usize] {
            pending.push((
                file,
                occ.sym as usize - slots[file].1,
                ShardedGlobalId::new(shard, ShardGlobalId::from_usize_unchecked(r.index(count)?)),
            ));
        }
    }
    if !r.0.is_empty() {
        return None;
    }
    // Commit only after the whole shard decoded and all indices were validated.
    for (file, index, value) in pending {
        unsafe {
            slots[file].0.write(index, value);
        }
    }
    session.accept(key, bytes, false);
    Some(ShardOut {
        map,
        globals,
        errors: Vec::new(),
        saw_common,
        positional_history,
        undefined,
        tls_candidates,
    })
}

#[cfg(test)]
mod cost_tests {
    use super::worthwhile;
    #[test]
    fn absent_work_and_large_single_name_tables_rebuild_directly() {
        assert!(!worthwhile(0, std::iter::empty()));
        assert!(worthwhile(2, [1, 1].into_iter()));
        assert!(!worthwhile(160, std::iter::repeat_n(1, 160)));
        assert!(worthwhile(
            160,
            (0..160).map(|i| if i == 159 { 2 } else { 1 })
        ));
    }
}
