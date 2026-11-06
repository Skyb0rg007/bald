use anyhow::{Result, anyhow, bail};
use rayon::prelude::*;
use std::sync::OnceLock;

use bald_input_parse::{parse_object, parse_object_prehashed};
use bald_input_scan::{is_bitcode, scan_elf_member};
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileRef, GsymMeta, LoadedFile, MemberUnit, ObjectFile, RawInput};

/// Loaded files and optional raw indices of unclaimed partial-link IR.
pub type Materialized<'link> = (Vec<LoadedFile<'link>>, Option<Box<Vec<usize>>>);

#[inline]
fn with_archive_origin<'link>(
    object: &'link mut ObjectFile<'link>,
    (archive_name_len, rank): (u32, u32),
) -> FileRef<'link> {
    object.origin = object.origin.with_rank(rank);
    if archive_name_len != 0 {
        object.origin = object.origin.with_archive_name_len(archive_name_len);
    }
    object
}

/// Convert expanded units into loaded files. Expansion already did the heavy
/// per-unit work (parse / summarize / DSO parse), so the common case is a
/// cheap serial repack. Only unclaimed LTO candidates still need real work —
/// a rare case, handled in parallel when present.
pub fn materialize_raw<'link>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    lld: bool,
) -> Result<Vec<LoadedFile<'link>>> {
    materialize_partial(storage, raw, lld, false).map(|(loaded, _)| loaded)
}

/// Capture IR identity only in the existing unclaimed-LTO materialization path.
pub fn materialize_partial<'link>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    lld: bool,
    partial: bool,
) -> Result<Materialized<'link>> {
    if raw.iter().any(|u| matches!(u, RawInput::Lto(_))) {
        let unclaimed = partial.then(|| {
            storage.allow_relocatable_lto();
            Box::new(
                raw.iter()
                    .enumerate()
                    .filter_map(|(index, unit)| match unit {
                        RawInput::Lto(_) => Some(index),
                        RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
                    })
                    .collect(),
            )
        });
        let loaded = raw.into_par_iter().map(|unit| materialize_one(storage, unit, lld)).collect::<Result<_>>()?;
        return Ok((loaded, unclaimed));
    }
    // Reserve up front: collecting into `Result<Vec<_>>` discards the size
    // hint, and `LoadedFile` is wide enough that the doubling re-copies show
    // up on the profile.
    let mut out = Vec::with_capacity(raw.len());
    for u in raw {
        out.push(materialize_one(storage, u, lld)?);
    }
    Ok((out, None))
}

fn materialize_one<'link>(storage: &'link LinkStorage, raw: RawInput<'link>, lld: bool) -> Result<LoadedFile<'link>> {
    match raw {
        RawInput::Object(obj) => Ok(LoadedFile::Eager(obj)),
        // An LTO candidate no plugin claimed. A command-line unit parses like
        // a named object (fat LTO objects link via their machine code; raw
        // bitcode gets `parse_object`'s clear diagnostic). A lazy member
        // joins the extraction fixpoint (bitcode members get the summary
        // scanner's diagnostic).
        RawInput::Lto(u) => {
            let (name, data) = (u.name, u.data);
            if u.lazy {
                if is_bitcode(data) {
                    if !lld {
                        // An unclaimed lazy member contributes no definitions,
                        // exactly as GNU's plugin archive scan treats it.
                        return Ok(LoadedFile::Lazy(storage.with_arena(|arena| unsafe {
                            arena.boxed_borrowed(MemberUnit {
                                grouped: u.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                                has_deplibs: false,
                                name,
                                data,
                                archive_name_len: u.archive_name_len,
                                rank: u.rank,
                                read_until: u.rank.into(),
                                syms: &[],
                                meta: &[],
                            })
                        })));
                    }
                    bail!(
                        "{name}: LLVM bitcode (LTO) archive member, but no linker plugin \
                         claimed it. Pass -plugin <LLVMgold.so|liblto_plugin.so>, or \
                         recompile without -flto / with -ffat-lto-objects"
                    );
                }
                // A declined fat LTO member still links via its machine code.
                let scan = scan_elf_member(storage, name, data)?;
                // SAFETY: metadata teardown does not read borrowed input.
                Ok(LoadedFile::Lazy(storage.with_arena(|arena| unsafe {
                    arena.boxed_borrowed(MemberUnit {
                        grouped: u.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                        has_deplibs: scan.has_deplibs,
                        name,
                        archive_name_len: u.archive_name_len,
                        rank: u.rank,
                        read_until: u.rank.into(),
                        data,
                        syms: scan.symbols,
                        meta: scan.metadata,
                    })
                })))
            } else {
                let object = parse_object(storage, name, data)?;
                object.origin = object.origin.with_rank(u.rank);
                Ok(LoadedFile::Eager(with_archive_origin(object, (u.archive_name_len, u.rank))))
            }
        }
        RawInput::Member(u) => Ok(LoadedFile::Lazy(u)),
        RawInput::Dso(dso) => Ok(LoadedFile::Dso(dso)),
    }
}

/// Parse slots for the extraction fixpoint's pipeline.
///
/// The drain is a serial worklist that leaves most cores idle, and the very
/// next thing the link does is parse the members it just marked live, which
/// is pure parallel work depending only on each member's bytes. `select_live`
/// fills these slots as it marks, so the parse happens inside the drain's
/// idle window instead of after it.
///
/// Slots are indexed by file, so the resulting order is exactly what the
/// sequential pass produced; parsing is a pure function of the member's
/// bytes, so the contents are identical too.
struct PreSlot<'link> {
    object: OnceLock<Result<&'link ObjectFile<'link>>>,
    globals: OnceLock<&'link [GsymMeta]>,
}

pub struct PreParsed<'link>(Vec<PreSlot<'link>>);

impl<'link> PreParsed<'link> {
    pub fn new(n: usize) -> Self {
        PreParsed((0..n).map(|_| PreSlot { object: OnceLock::new(), globals: OnceLock::new() }).collect())
    }
    /// Retain the extraction pass's parser-native metadata for a lazy member.
    /// Rows are exactly parallel to that member's global symbol table.
    pub fn remember_globals(&self, idx: usize, globals: &'link [GsymMeta]) {
        let remembered = self.0[idx].globals.get_or_init(|| globals);
        assert!(
            remembered.len() == globals.len() && std::ptr::eq(remembered.as_ptr(), globals.as_ptr()),
            "file {idx} received two different prehashed global tables"
        );
    }
    /// Parse member `idx` into its slot. Called from the drain's scope.
    pub fn fill(
        &self,
        storage: &'link LinkStorage,
        idx: usize,
        name: &'link str,
        data: &'link [u8],
        origin: (u32, u32),
    ) -> Option<&'link ObjectFile<'link>> {
        let parsed = self.0[idx].object.get_or_init(|| {
            match self.0[idx].globals.get().copied() {
                Some(globals) => parse_object_prehashed(storage, name, data, globals),
                // Defensive: extraction records metadata before it can spawn.
                None => parse_object(storage, name, data),
            }
            .map(|object| with_archive_origin(object, origin))
        });
        parsed.as_ref().ok().copied()
    }
    fn take(&self, idx: usize) -> Option<Result<&'link ObjectFile<'link>>> {
        self.0[idx].object.get().map(|r| match r {
            Ok(o) => Ok(*o),
            // anyhow::Error is not Clone; re-raise with the same message.
            Err(e) => Err(anyhow!("{e:#}")),
        })
    }
}

/// Parsed inputs split by kind while retaining their positions in the
/// expanded input table.
pub struct MaterializedInputs<'link> {
    pub files: Vec<FileRef<'link>>,
    pub dsos: Vec<bald_dynamic::SharedObject<'link>>,
    pub file_indices: Vec<usize>,
    pub dso_indices: Vec<usize>,
}

impl<'link> MaterializedInputs<'link> {
    fn new(
        indexed: Vec<(usize, FileRef<'link>)>,
        dsos: Vec<bald_dynamic::SharedObject<'link>>,
        dso_indices: Vec<usize>,
    ) -> Self {
        let (file_indices, files) = indexed.into_iter().unzip();
        Self { files, dsos, file_indices, dso_indices }
    }
}

/// The live subset chosen by the extraction fixpoint, plus the original loaded-file index of every returned
/// object and DSO. The extraction pipeline uses object indices to attach
/// per-member analyses prepared beside parsing; dynamic layout uses both
/// vectors to preserve positional `--as-needed` decisions after the two input
/// kinds have been split apart.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn materialize_pre_indexed<'link>(
    storage: &'link LinkStorage,
    loaded: Vec<LoadedFile<'link>>,
    live: &[bool],
    pre: Option<&PreParsed<'link>>,
) -> Result<MaterializedInputs<'link>> {
    let mut dsos = Vec::new();
    let mut dso_indices = Vec::new();
    // Reserve once to avoid re-copying the input records as this table grows.
    let mut objs = Vec::with_capacity(loaded.len());
    for (i, (f, &keep)) in loaded.into_iter().zip(live).enumerate() {
        if !keep {
            continue;
        }
        match f {
            LoadedFile::Dso(dso) => {
                dso_indices.push(i);
                dsos.push(*dso);
            }
            other => objs.push((i, other)),
        }
    }
    // Only extracted lazy members still need parsing; an all-eager list (the
    // common object-only link) skips the parallel pass and its barrier.
    // The dense table holds borrows of the arena-resident objects — nothing
    // is moved or copied out of the arena.
    let indexed: Vec<(usize, FileRef<'link>)> = if objs.iter().any(|(_, f)| matches!(f, LoadedFile::Lazy(_))) {
        par_collect_ok(objs.into_par_iter().map(|(i, f)| {
            let obj = match f {
                LoadedFile::Eager(obj) => Ok(obj),
                // Served from the drain's pipeline when it got there first; the
                // fallback keeps this correct if the pipeline is off or a slot
                // was never filled.
                LoadedFile::Lazy(member) => match pre.and_then(|p| p.take(i)) {
                    Some(r) => r,
                    // The scan already produced parser-native metadata, even
                    // when this small archive did not start a parse pipeline.
                    None => parse_object_prehashed(storage, member.name, member.data, member.meta)
                        .map(|o| with_archive_origin(o, (member.archive_name_len, member.rank))),
                },
                LoadedFile::Dso(_) => unreachable!(),
            }?;
            Ok((i, obj))
        }))?
    } else {
        objs.into_iter()
            .map(|(i, f)| match f {
                LoadedFile::Eager(obj) => (i, obj),
                LoadedFile::Lazy(_) | LoadedFile::Dso(_) => unreachable!(),
            })
            .collect()
    };
    Ok(MaterializedInputs::new(indexed, dsos, dso_indices))
}

/// Materialize the selected subset of a non-LTO raw input table directly.
///
/// Large sparse archives should not first expand every pointer-sized
/// `RawInput::Member` into a wide `LoadedFile` only to discard almost all of
/// them after extraction. The raw summaries are already sufficient for the
/// fixpoint; this consumes its live mask and parses just the selected rows,
/// retaining original indices for the parse/merge/GC pipelines.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn materialize_selected_raw<'link>(
    storage: &'link LinkStorage,
    raw: Vec<RawInput<'link>>,
    live: &[bool],
    pre: Option<&PreParsed<'link>>,
) -> Result<MaterializedInputs<'link>> {
    let selected = live.iter().filter(|&&keep| keep).count();
    let mut dsos = Vec::new();
    let mut dso_indices = Vec::new();
    let mut objs = Vec::with_capacity(selected);
    for (i, (unit, &keep)) in raw.into_iter().zip(live).enumerate() {
        if !keep {
            continue;
        }
        match unit {
            RawInput::Dso(dso) => {
                dso_indices.push(i);
                dsos.push(*dso);
            }
            other => objs.push((i, other)),
        }
    }
    let indexed: Vec<(usize, FileRef<'link>)> = par_collect_ok(objs.into_par_iter().map(|(i, unit)| {
        let obj = match unit {
            RawInput::Object(obj) => Ok(obj),
            RawInput::Member(member) => match pre.and_then(|p| p.take(i)) {
                Some(result) => result,
                None => parse_object_prehashed(storage, member.name, member.data, member.meta)
                    .map(|obj| with_archive_origin(obj, (member.archive_name_len, member.rank))),
            },
            // The driver only selects this path after proving no LTO unit
            // remains, but keep the failure explicit if that invariant is
            // ever weakened.
            RawInput::Lto(_) => {
                return Err(bald_error::internal("internal error: LTO unit in raw materialization"));
            }
            RawInput::Dso(_) => unreachable!(),
        }?;
        Ok((i, obj))
    }))?;
    Ok(MaterializedInputs::new(indexed, dsos, dso_indices))
}

#[cfg(test)]
mod tests;
