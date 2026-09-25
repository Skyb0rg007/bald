//! Build Mach-O dyld rebase, bind, export, chained-fixup, and function-start blobs.

use std::collections::hash_map::Entry;

use anyhow::{Context, Result};
use bald_macho::{BIND_SPECIAL_DYLIB_FLAT_LOOKUP, S_ATTR_PURE_INSTRUCTIONS};
use bald_macho_core::{
    Def, Imports, MachoPlacements, OutSec, OutputMode, SegOut, matches_symbol_pattern,
};
use bald_macho_dyld::{self as macho_dyld, Bind, Export, Rebase};
use bald_macho_ids::{AtomId, DylibOrdinal, OutputSegmentId, TlvpSlotId};
use bald_macho_input::MachoObject;
use bald_macho_link_util::{
    DirectBindInputs, NamedBind, RebaseInputs, collect_direct_binds, collect_rebases,
};
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_reloc_target::final_addr;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct DyldContext<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub names: &'a NameTable,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub import_ordinals: &'a FxHashMap<NameId, DylibOrdinal>,
    pub weak_imports: &'a FxHashSet<NameId>,
}

pub struct DyldImage<'a> {
    pub output: &'a mut [u8],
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
    pub common_symbols: &'a [(NameId, u64, u8)],
    pub local_got_rebases: &'a [u64],
    pub tlvp_rebases: &'a [(u64, u64)],
    pub tlvp_imports: &'a [(TlvpSlotId, NameId)],
    pub got_names: &'a [NameId],
    pub got_addr: u64,
    pub tlvp_addr: u64,
}

pub struct DyldMode<'a> {
    pub output: OutputMode,
    pub chained: bool,
    pub arm64e: bool,
    pub aliases: &'a [(String, String)],
    pub exported_symbols: Option<&'a [String]>,
    pub unexported_symbols: Option<&'a [String]>,
}

pub struct DyldInput<'a> {
    pub context: DyldContext<'a>,
    pub image: DyldImage<'a>,
    pub fixups: DyldFixups<'a>,
    pub mode: DyldMode<'a>,
}

pub struct DyldBlobs {
    pub rebase: Vec<u8>,
    pub bind: Vec<u8>,
    pub export: Vec<u8>,
    pub chained: Vec<u8>,
    pub function_starts: Vec<u8>,
    pub import_symbols: Vec<NameId>,
    pub import_ordinals: FxHashMap<NameId, DylibOrdinal>,
}

pub fn build(input: DyldInput<'_>) -> Result<DyldBlobs> {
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
            },
        image:
            DyldImage {
                output,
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
                common_symbols,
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
                aliases,
                exported_symbols,
                unexported_symbols,
            },
    } = input;
    let dylib = output_mode.is_dylib_like();

    let text_segment = OutputSegmentId::from_usize_unchecked(if dylib { 0 } else { 1 });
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
    let mut export_blob = Vec::new();
    let mut all_rebases: Vec<Rebase> = Vec::new();
    let mut all_binds: Vec<Bind> = Vec::new();
    let mut import_symbols: Vec<NameId> = Vec::new();
    let mut seen_imports: FxHashSet<NameId> = FxHashSet::default();

    if output_mode.has_dyld() {
        let mut rebases = collect_rebases(&RebaseInputs {
            out_sections: sections,
            placements,
            objects,
            object_names,
            imports: &import_set,
            text_segment_index: text_segment,
            data_segments,
            image_base: base,
            text_vmsize,
        })?;
        for &(_, slot_address) in tlvp_rebases {
            let (segment, segment_base) = segment_of(slot_address);
            rebases.push(Rebase {
                seg: segment,
                seg_off: slot_address - segment_base,
                auth: None,
            });
        }
        for &slot_address in local_got_rebases {
            let (segment, segment_base) = segment_of(slot_address);
            rebases.push(Rebase {
                seg: segment,
                seg_off: slot_address - segment_base,
                auth: None,
            });
        }
        if chained {
            all_rebases = rebases;
        } else {
            rebase_blob = macho_dyld::encode_rebase(rebases);
        }
    }

    if dylib {
        let mut exports = collect_exports(&ExportInputs {
            objects,
            placements,
            sections,
            globals,
            common_symbols,
            names,
            aliases,
            base,
        });
        filter_exports(&mut exports, exported_symbols, unexported_symbols);
        export_blob = macho_dyld::encode_exports(exports);
    }

    if output_mode.has_dyld() {
        let mut binds = Vec::new();
        for (index, name) in got_names.iter().enumerate() {
            push_import(*name, &mut import_symbols, &mut seen_imports);
            let address = got_addr + (index * 8) as u64;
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
        for (index, name) in tlvp_imports {
            push_import(*name, &mut import_symbols, &mut seen_imports);
            let address = tlvp_addr + (index.index() * 8) as u64;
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
            imports: &import_set,
            text_segment_index: text_segment,
            data_segments,
            weak_imports,
        })? {
            push_import(name, &mut import_symbols, &mut seen_imports);
            binds.push(bind);
        }
        if chained {
            all_binds = binds;
        } else {
            bind_blob = macho_dyld::encode_bind(&binds);
        }
    }

    let chained_blob = if chained {
        build_chained(ChainedInput {
            output,
            binds: &all_binds,
            rebases: &all_rebases,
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
        })?
    } else {
        Vec::new()
    };

    Ok(DyldBlobs {
        rebase: rebase_blob,
        bind: bind_blob,
        export: export_blob,
        chained: chained_blob,
        function_starts,
        import_symbols,
        import_ordinals: import_set,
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
                if sections[placement.out_sec.index()].flags & S_ATTR_PURE_INSTRUCTIONS == 0
                    || object.sym_name(symbol).starts_with(b"L")
                {
                    return None;
                }
                let input_section = &object.sections[section_index];
                let address = sections[placement.out_sec.index()].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                Some(address - base)
            })
        })
        .collect();
    starts.par_sort_unstable();
    macho_dyld::encode_function_starts(starts)
}

struct ExportInputs<'a> {
    objects: &'a [MachoObject<'a>],
    placements: &'a MachoPlacements,
    sections: &'a [OutSec],
    globals: &'a FxHashMap<NameId, Def>,
    common_symbols: &'a [(NameId, u64, u8)],
    names: &'a NameTable,
    aliases: &'a [(String, String)],
    base: u64,
}

fn collect_exports(input: &ExportInputs<'_>) -> Vec<Export> {
    let &ExportInputs {
        objects,
        placements,
        sections,
        globals,
        common_symbols,
        names,
        aliases,
        base,
    } = input;
    use rayon::prelude::*;
    // Per object in parallel, concatenated in object order.
    let mut exports: Vec<Export> = objects
        .par_iter()
        .enumerate()
        .flat_map_iter(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter_map(move |(symbol_index, symbol)| {
                if symbol.is_stab()
                    || !symbol.is_ext()
                    || !symbol.is_defined_sect()
                    || symbol.is_private_ext()
                {
                    return None;
                }
                let section_index = object.sym_sect[symbol_index].index();
                let placement =
                    placements.get(AtomId::from_indices_unchecked(object_index, section_index))?;
                let input_section = &object.sections[section_index];
                let address = sections[placement.out_sec.index()].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                Some(Export {
                    name: object.sym_name(symbol).to_vec(),
                    addr: address - base,
                    weak: symbol.is_weak_def(),
                })
            })
        })
        .collect();
    exports.extend(common_symbols.iter().map(|(name, address, _)| Export {
        name: names[*name].to_vec(),
        addr: address - base,
        weak: false,
    }));
    for (real_name, alias) in aliases {
        if let Some(&definition) = names
            .find(real_name.as_bytes())
            .and_then(|name| globals.get(&name))
        {
            exports.push(Export {
                name: alias.as_bytes().to_vec(),
                addr: final_addr(sections, placements, objects, definition) - base,
                weak: false,
            });
        }
    }
    exports
}

fn filter_exports(
    exports: &mut Vec<Export>,
    exported: Option<&[String]>,
    unexported: Option<&[String]>,
) {
    if let Some(patterns) = exported {
        exports.retain(|export| matches_symbol_pattern(&export.name, patterns));
    }
    if let Some(patterns) = unexported {
        exports.retain(|export| !matches_symbol_pattern(&export.name, patterns));
    }
}

fn push_import(name: NameId, imports: &mut Vec<NameId>, seen: &mut FxHashSet<NameId>) {
    if seen.insert(name) {
        imports.push(name);
    }
}

struct ChainedInput<'a> {
    output: &'a mut [u8],
    binds: &'a [Bind],
    rebases: &'a [Rebase],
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

fn build_chained(input: ChainedInput<'_>) -> Result<Vec<u8>> {
    let ChainedInput {
        output,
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
    use bald_macho_chain_encoding::Fixup;
    use bald_macho_chain_encoding::FixupKind;
    use bald_macho_chain_encoding::Import;
    use bald_macho_chain_encoding::ImportId;
    use bald_macho_chain_encoding::SegmentSpan;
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
    for bind in binds {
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
    for rebase in rebases {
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
                target: target.saturating_sub(base),
            },
            auth: rebase.auth,
        });
    }

    let mut spans = Vec::new();
    if !dylib {
        spans.push(SegmentSpan { offset: 0, size: 0 });
    }
    spans.push(SegmentSpan {
        offset: 0,
        size: text_vmsize,
    });
    spans.extend(data_segments.iter().map(|segment| SegmentSpan {
        offset: segment.vmaddr - base,
        size: segment.vmsize,
    }));
    spans.push(SegmentSpan {
        offset: data_vmaddr - base + data_vmsize,
        size: 0,
    });
    bald_macho_chained::build(output, &spans, &mut fixups, &imports, page, arm64e)
        .map_err(anyhow::Error::msg)
}
