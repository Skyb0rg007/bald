//! Build Mach-O dyld rebase, bind, export, chained-fixup, and function-start blobs.

use std::collections::hash_map::Entry;

use anyhow::{Context, Result};
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec, OutputMode, SegOut};
use bald_macho_dyld::{self as macho_dyld, Bind, Rebase, WeakBind};
use bald_macho_ids::{AtomId, DylibOrdinal, OutputSegmentId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_link_util::{
    DataPointers, DirectBindInputs, NamedBind, RebaseInputs, collect_direct_binds, collect_rebases,
};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_types::{
    BIND_SPECIAL_DYLIB_FLAT_LOOKUP, BIND_SPECIAL_DYLIB_WEAK_LOOKUP, S_ATTR_PURE_INSTRUCTIONS,
};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct DyldContext<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable<'a>,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub import_ordinals: &'a FxHashMap<NameId, DylibOrdinal>,
    pub weak_imports: &'a FxHashSet<NameId>,
    pub imported_weak_defs: &'a FxHashSet<NameId>,
    /// Exported weak definitions of this image that dyld may coalesce with
    /// another image's copy: classic references need rebases and weak binds.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// Strong exports replacing dependency weak definitions, for classic dyld.
    pub strong_overrides: &'a [&'a [u8]],
    /// Those of `weak_defs` bound by flat lookup instead (-flat_namespace).
    pub interposable: &'a FxHashSet<NameId>,
}

pub struct DyldImage<'a> {
    pub sections: &'a [OutSec],
    pub data_segments: &'a [SegOut],
    pub base: u64,
    pub page: u64,
    pub text_vmsize: u64,
    pub data_fileoff: u64,
    pub data_vmaddr: u64,
    pub data_vmsize: u64,
}

pub struct DyldFixups<'a> {
    pub imports: &'a Imports,
    pub local_got_rebases: &'a [u64],
    pub tlvp_rebases: &'a [(u64, u64)],
    pub tlvp_imports: &'a [(TlvpSlotId, NameId)],
    pub got_names: &'a [NameId],
    pub got_addr: u64,
    pub tlvp_addr: u64,
}

pub struct DyldMode {
    pub output: OutputMode,
    pub chained: bool,
    pub arm64e: bool,
    /// `-no_pie`: the image loads where it was linked, so nothing is
    /// rebased; binds still apply.
    pub no_pie: bool,
}

pub struct DyldInput<'a> {
    pub context: DyldContext<'a>,
    pub image: DyldImage<'a>,
    pub fixups: DyldFixups<'a>,
    pub mode: DyldMode,
}

pub struct DyldBlobs {
    pub rebase: Vec<u8>,
    pub bind: Vec<u8>,
    /// Classic weak-bind opcodes (empty for chained fixups, which carry
    /// weak-lookup imports instead).
    pub weak_bind: Vec<u8>,
    /// MH_BINDS_TO_WEAK: some location is weak-bound, in either format.
    pub binds_to_weak: bool,
    pub chained: Vec<u8>,
    pub function_starts: Vec<u8>,
    pub import_symbols: Vec<NameId>,
    pub import_ordinals: FxHashMap<NameId, DylibOrdinal>,
}

/// Everything but the chained fixups, which [`DyldPlan::apply`] writes into
/// the image: planning reads only the layout, so it can run while the image
/// is relocated.
pub struct DyldPlan<'a> {
    blobs: DyldBlobs,
    chained: Option<ChainedInput<'a>>,
}

impl DyldPlan<'_> {
    /// Thread the chained fixups through the relocated image.
    pub fn apply(self, output: &mut [u8]) -> Result<DyldBlobs> {
        let mut blobs = self.blobs;
        if let Some(chained) = self.chained {
            blobs.chained = build_chained(output, chained)?;
        }
        Ok(blobs)
    }
}

pub fn plan(input: DyldInput<'_>) -> Result<DyldPlan<'_>> {
    let DyldInput {
        context:
            DyldContext {
                objects,
                placements,
                names,
                object_names,
                globals,
                import_ordinals,
                weak_imports,
                imported_weak_defs,
                weak_defs,
                strong_overrides,
                interposable,
            },
        image:
            DyldImage {
                sections,
                data_segments,
                base,
                page,
                text_vmsize,
                data_fileoff,
                data_vmaddr,
                data_vmsize,
            },
        fixups:
            DyldFixups {
                imports,
                local_got_rebases,
                tlvp_rebases,
                tlvp_imports,
                got_names,
                got_addr,
                tlvp_addr,
            },
        mode:
            DyldMode {
                output: output_mode,
                chained,
                arm64e,
                no_pie,
            },
    } = input;
    let dylib = output_mode.is_dylib_like();

    let text_segment =
        OutputSegmentId::from_usize_unchecked(if dylib || base == 0 { 0 } else { 1 });
    let segment_of = |address: u64| -> (OutputSegmentId, u64) {
        for (index, segment) in data_segments.iter().enumerate() {
            if address >= segment.vmaddr && address < segment.vmaddr + segment.vmsize {
                return (
                    OutputSegmentId::from_usize_unchecked(text_segment.index() + 1 + index),
                    segment.vmaddr,
                );
            }
        }
        (text_segment, base)
    };
    let import_set: FxHashMap<NameId, DylibOrdinal> = imports
        .names
        .iter()
        .map(|name| {
            (
                *name,
                import_ordinals
                    .get(name)
                    .copied()
                    .unwrap_or(DylibOrdinal::from_raw(i64::from(
                        BIND_SPECIAL_DYLIB_FLAT_LOOKUP,
                    ))),
            )
        })
        .collect();

    let function_starts = build_function_starts(objects, placements, sections, base);
    let mut rebase_blob = Vec::new();
    let mut bind_blob = Vec::new();
    let mut weak_bind_blob = Vec::new();
    let mut binds_to_weak = false;
    let mut all_rebases: Vec<Rebase> = Vec::new();
    let mut all_binds: Vec<Bind> = Vec::new();
    let mut import_symbols: Vec<NameId> = Vec::new();
    let mut seen_imports: FxHashSet<NameId> = FxHashSet::default();

    if output_mode.has_dyld() {
        let DataPointers {
            mut rebases,
            mut weak_binds,
        } = collect_rebases(&RebaseInputs {
            out_sections: sections,
            placements,
            objects,
            globals,
            object_names,
            imports: &import_set,
            text_segment_index: text_segment,
            data_segments,
            image_base: base,
            text_vmsize,
            weak_defs,
            no_pie,
        })?;
        // GOT and TLVP slots for coalescible definitions are weak-bound;
        // dyld points them at whichever image's copy wins.
        let mut weak_slots: FxHashMap<u64, NameId> = FxHashMap::default();
        if !weak_defs.is_empty() {
            for (name, address) in imports.local_got.iter().chain(&imports.tlv) {
                if weak_defs.contains(name) {
                    weak_slots.insert(*address, *name);
                }
            }
        }
        for (&address, &name) in &weak_slots {
            let (segment, segment_base) = segment_of(address);
            weak_binds.push(WeakBind {
                seg: segment,
                seg_off: address - segment_base,
                name: names[name].to_vec(),
                addend: 0,
                auth: None,
            });
        }
        let slot_rebases = (tlvp_rebases.iter().map(|&(_, address)| address))
            .chain(local_got_rebases.iter().copied())
            .filter(|address| !weak_slots.contains_key(address))
            .filter(|_| !no_pie);
        for slot_address in slot_rebases {
            let (segment, segment_base) = segment_of(slot_address);
            rebases.push(Rebase {
                seg: segment,
                seg_off: slot_address - segment_base,
                auth: None,
            });
        }
        let mut binds = Vec::new();
        let slot_binds = (got_names.iter().enumerate())
            .map(|(index, name)| (name, got_addr + (index * 8) as u64))
            .chain(
                (tlvp_imports.iter())
                    .map(|(index, name)| (name, tlvp_addr + (index.index() * 8) as u64)),
            );
        for (name, address) in slot_binds {
            push_import(*name, &mut import_symbols, &mut seen_imports);
            let (segment, segment_base) = segment_of(address);
            binds.push(Bind {
                seg: segment,
                seg_off: address - segment_base,
                auth: None,
                dylib_ordinal: import_set.get(name).copied().unwrap_or(DylibOrdinal::SELF),
                name: names[*name].to_vec(),
                addend: 0,
                weak: weak_imports.contains(name),
            });
        }
        for NamedBind { name, bind } in collect_direct_binds(&DirectBindInputs {
            out_sections: sections,
            placements,
            objects,
            object_names,
            names,
            imports: &import_set,
            text_segment_index: text_segment,
            data_segments,
            weak_imports,
        })? {
            push_import(name, &mut import_symbols, &mut seen_imports);
            binds.push(bind);
        }
        // A flat-namespace dylib's own strong exports are bound by name,
        // not coalesced.
        if !interposable.is_empty() {
            let (flat, weak): (Vec<WeakBind>, Vec<WeakBind>) =
                weak_binds.into_iter().partition(|bind| {
                    names
                        .find(&bind.name)
                        .is_some_and(|n| interposable.contains(&n))
                });
            weak_binds = weak;
            binds.extend(flat.into_iter().map(|bind| Bind {
                seg: bind.seg,
                seg_off: bind.seg_off,
                dylib_ordinal: DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_FLAT_LOOKUP)),
                name: bind.name,
                addend: bind.addend,
                weak: false,
                auth: bind.auth,
            }));
        }
        if chained {
            all_rebases = rebases;
        } else {
            // Coalescing can keep this image's definition without rewriting
            // its weak locations. Slide their linked defaults first.
            if !no_pie {
                rebases.extend(weak_binds.iter().map(|bind| Rebase {
                    seg: bind.seg,
                    seg_off: bind.seg_off,
                    auth: bind.auth,
                }));
            }
            rebase_blob = macho_dyld::encode_rebase(rebases)?;
        }
        // Classic dyld keeps the provider bind and additionally coalesces
        // each weak location, without rebasing its initial zero.
        let imported_weak = |bind: &Bind| {
            names
                .find(&bind.name)
                .is_some_and(|name| imported_weak_defs.contains(&name))
        };
        binds_to_weak = !weak_binds.is_empty()
            || (!imported_weak_defs.is_empty() && binds.iter().any(imported_weak));
        if !chained && !imported_weak_defs.is_empty() {
            weak_binds.extend(binds.iter().filter(|bind| imported_weak(bind)).map(|bind| {
                WeakBind {
                    seg: bind.seg,
                    seg_off: bind.seg_off,
                    name: bind.name.clone(),
                    addend: bind.addend,
                    auth: bind.auth,
                }
            }));
        }
        if chained && !imported_weak_defs.is_empty() {
            for bind in binds.iter_mut().filter(|bind| {
                imported_weak(bind)
                    && bind.dylib_ordinal.raw() != i64::from(BIND_SPECIAL_DYLIB_FLAT_LOOKUP)
            }) {
                bind.dylib_ordinal =
                    DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_WEAK_LOOKUP));
            }
        }
        if chained {
            // A chained import with the weak-lookup ordinal is the analogue
            // of a weak-bind opcode.
            binds.extend(weak_binds.into_iter().map(|weak| Bind {
                seg: weak.seg,
                seg_off: weak.seg_off,
                dylib_ordinal: DylibOrdinal::from_raw(i64::from(BIND_SPECIAL_DYLIB_WEAK_LOOKUP)),
                name: weak.name,
                addend: weak.addend,
                weak: false,
                auth: weak.auth,
            }));
            all_binds = binds;
        } else {
            bind_blob = macho_dyld::encode_bind(&binds)?;
            weak_bind_blob = macho_dyld::encode_weak_bind(weak_binds, strong_overrides)?;
        }
    }

    let chained = chained.then_some(ChainedInput {
        binds: all_binds,
        rebases: all_rebases,
        data_segments,
        text_segment,
        base,
        data_fileoff,
        data_vmaddr,
        data_vmsize,
        text_vmsize,
        page,
        dylib,
        arm64e,
    });

    Ok(DyldPlan {
        blobs: DyldBlobs {
            rebase: rebase_blob,
            bind: bind_blob,
            weak_bind: weak_bind_blob,
            binds_to_weak,
            chained: Vec::new(),
            function_starts,
            import_symbols,
            import_ordinals: import_set,
        },
        chained,
    })
}

fn build_function_starts(
    objects: &[MachoObject],
    placements: &MachoPlacements,
    sections: &[OutSec],
    base: u64,
) -> Vec<u8> {
    use rayon::prelude::*;
    // Per object in parallel; the encoder's sort then meets sorted input.
    let mut starts: Vec<u64> = objects
        .par_iter()
        .enumerate()
        .flat_map_iter(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter_map(move |(symbol_index, symbol)| {
                if symbol.is_stab() || !symbol.is_defined_sect() {
                    return None;
                }
                let section_index = object.sym_sect[symbol_index].index();
                let placement =
                    placements.get(AtomId::from_indices_unchecked(object_index, section_index))?;
                let input_section = &object.sections[section_index];
                // An empty atom (a section-start label of an empty `__text`)
                // starts no function; a patch may place it in the reserve.
                if sections[placement.out_sec.index()].flags & S_ATTR_PURE_INSTRUCTIONS == 0
                    || input_section.size == 0
                    || object.sym_name(symbol).starts_with(b"L")
                {
                    return None;
                }
                // A malformed value outside its section gets no function start.
                let address = sections[placement.out_sec.index()]
                    .addr
                    .checked_add(placement.offset)?
                    .checked_add(symbol.n_value.checked_sub(input_section.addr)?)?;
                address.checked_sub(base)
            })
        })
        .collect();
    starts.par_sort_unstable();
    macho_dyld::encode_function_starts(starts)
}

fn push_import(name: NameId, imports: &mut Vec<NameId>, seen: &mut FxHashSet<NameId>) {
    if seen.insert(name) {
        imports.push(name);
    }
}

struct ChainedInput<'a> {
    binds: Vec<Bind>,
    rebases: Vec<Rebase>,
    data_segments: &'a [SegOut],
    text_segment: OutputSegmentId,
    base: u64,
    data_fileoff: u64,
    data_vmaddr: u64,
    data_vmsize: u64,
    text_vmsize: u64,
    page: u64,
    dylib: bool,
    arm64e: bool,
}

fn build_chained(output: &mut [u8], input: ChainedInput<'_>) -> Result<Vec<u8>> {
    let ChainedInput {
        binds,
        rebases,
        data_segments,
        text_segment,
        base,
        data_fileoff,
        data_vmaddr,
        data_vmsize,
        text_vmsize,
        page,
        dylib,
        arm64e,
    } = input;
    use bald_macho_chain_encoding::{Fixup, FixupKind, Import, ImportId, SegmentSpan};
    let mut imports = Vec::new();
    let mut import_indices: FxHashMap<Vec<u8>, ImportId> = FxHashMap::default();
    let mut fixups = Vec::new();
    let segment_address = |segment: OutputSegmentId| -> (u64, u64) {
        let index = segment.index().saturating_sub(text_segment.index() + 1);
        data_segments
            .get(index)
            .map(|segment| (segment.vmaddr, segment.fileoff))
            .unwrap_or((data_vmaddr, data_fileoff))
    };
    for bind in &binds {
        let import = match import_indices.entry(bind.name.clone()) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let import = ImportId::new(u32::try_from(imports.len())?);
                imports.push(Import {
                    name: bind.name.clone(),
                    lib_ordinal: bind.dylib_ordinal,
                    weak: bind.weak,
                });
                entry.insert(import);
                import
            }
        };
        fixups.push(Fixup {
            offset: segment_address(bind.seg).0 + bind.seg_off - base,
            kind: FixupKind::Bind {
                import,
                addend: bind.addend,
            },
            auth: bind.auth,
        });
    }
    for rebase in &rebases {
        let (segment_vmaddr, segment_fileoff) = segment_address(rebase.seg);
        let file_offset = (segment_fileoff + rebase.seg_off) as usize;
        let target = bald_output_field::Field::<8>::at(output, file_offset)
            .with_context(|| {
                format!("Mach-O rebase field at {file_offset:#x} is outside the output")
            })?
            .read_le();
        fixups.push(Fixup {
            offset: segment_vmaddr + rebase.seg_off - base,
            kind: FixupKind::Rebase {
                // Preserve an offset below the image base so the pointer
                // encoder rejects it, rather than silently pointing at the header.
                target: target.wrapping_sub(base),
            },
            auth: rebase.auth,
        });
    }

    let mut spans = Vec::new();
    if !dylib && base != 0 {
        spans.push(SegmentSpan {
            offset: 0,
            size: 0,
            file_offset: 0,
        });
    }
    spans.push(SegmentSpan {
        offset: 0,
        size: text_vmsize,
        file_offset: 0,
    });
    spans.extend(data_segments.iter().map(|segment| SegmentSpan {
        offset: segment.vmaddr - base,
        size: segment.vmsize,
        file_offset: segment.fileoff,
    }));
    spans.push(SegmentSpan {
        offset: data_vmaddr - base + data_vmsize,
        size: 0,
        file_offset: (data_segments.last())
            .map_or(data_fileoff, |segment| segment.fileoff + segment.filesize),
    });
    bald_macho_chained::build(output, &spans, &mut fixups, &imports, page, arm64e)
        .map_err(anyhow::Error::msg)
}
