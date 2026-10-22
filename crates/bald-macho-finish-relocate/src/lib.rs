//! Final Mach-O relocation, TLS descriptor, and unwind emission.

mod tls;

use anyhow::{Context, Result, bail};
use bald_macho_core::{Arch, Def, Imports, MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, OutputSectionId, PersonalityId};
use bald_macho_input::MachoObject;
use bald_macho_loh::apply_optimization_hints_arm64;
use bald_macho_names::{NameId, ObjectNames, SymbolKey};
use bald_macho_reloc::{RelocContext, apply_relocs_arm64, apply_relocs_x86_64};
use bald_macho_types::{
    S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL, SECTION_TYPE,
};
use bald_macho_unwind::Fde;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct RelocateInput<'a> {
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub output: &'a mut [u8],
    pub sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub folds: &'a bald_macho_atoms::Folds,
    pub object_names: &'a ObjectNames,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub imports: &'a Imports,
    pub arch: Arch,
    pub optimize_hints: bool,
    pub demangle: bool,
    /// Exported weak definitions dyld may coalesce; their local GOT slots
    /// are weak-bound.
    pub weak_defs: &'a FxHashSet<NameId>,
    /// The local GOT slots that hold a rebased image address (never an
    /// absolute value); only loads through these may be relaxed.
    pub rebased_got: &'a [u64],
    pub thunks: &'a bald_macho_thunks::BranchThunks,
}

pub fn relocate(input: RelocateInput<'_>) -> Result<()> {
    let RelocateInput {
        reuse,
        output,
        sections,
        placements,
        objects,
        folds,
        object_names,
        globals,
        imports,
        arch,
        optimize_hints,
        demangle,
        weak_defs,
        rebased_got,
        thunks,
    } = input;

    // Each job copies and patches only its own input section's output range,
    // so the jobs can share the image while retaining disjoint writes.
    {
        use rayon::prelude::*;
        let view = bald_parallel_write::SharedMut::new(output);
        let view = &view;
        let jobs: Vec<(ObjectId, InputSectionId, Placement)> = objects
            .par_iter()
            .enumerate()
            .flat_map_iter(|(object_index, object)| {
                object
                    .sections
                    .iter()
                    .enumerate()
                    .filter_map(move |(section_index, section)| {
                        let atom = AtomId::from_indices_unchecked(object_index, section_index);
                        let placement = placements.get(atom)?;
                        if sections[placement.out_sec.index()].zerofill || section.relocs.is_empty()
                        {
                            return None;
                        }
                        // A folded atom shares its representative's bytes and must
                        // not schedule a second writer for that range.
                        if folds.contains_key(&atom) {
                            return None;
                        }
                        Some((
                            ObjectId::from_usize_unchecked(object_index),
                            InputSectionId::from_usize_unchecked(section_index),
                            placement,
                        ))
                    })
            })
            .collect();
        let section_index = bald_macho_reloc_target::SectionIndex::new(objects);
        let context = RelocContext {
            sections: &section_index,
            out_secs: sections,
            placements,
            objects,
            object_names,
            globals,
            imports,
            demangle,
            thunks,
        };
        // Validate shared descriptors once, before any reuse or parallel
        // relocation work. Slotless operands validate their own definition.
        for name in imports.tlv.keys() {
            if let Some(&definition) = globals.get(name) {
                anyhow::ensure!(
                    context.is_tlv_definition(definition),
                    "TLV relocation requires a thread-local definition"
                );
            }
        }
        for symbol in imports.tlv_symbol.keys() {
            context.validate_tlv(symbol.object(), symbol.symbol())?;
        }
        check_tlv_got(sections, objects, object_names, globals, imports)?;
        tls::check(&context, &jobs, arch)?;
        jobs.into_par_iter().try_for_each(
            |(object_index, section_index, placement)| -> Result<()> {
                // SAFETY: every job owns its placement's non-overlapping range.
                let output = unsafe { view.as_mut_slice() };
                let object = &objects[object_index.index()];
                let bytes = object.section_bytes(&object.sections[section_index.index()]);
                let destination =
                    sections[placement.out_sec.index()].offset as usize + placement.offset as usize;
                let range = destination..destination + bytes.len();
                let mut ranges = vec![range.clone()];
                if reuse.is_some() {
                    ranges.extend(thunks.output_ranges(
                        AtomId::new(object_index, section_index),
                        object.sections[section_index.index()].relocs.len(),
                        sections,
                    ));
                }
                let proof = reuse.and_then(|_| {
                    bald_macho_replan_key::proof(
                        &context,
                        arch,
                        object_index,
                        section_index,
                        placement,
                    )
                });
                let key = reuse
                    .zip(proof.as_ref())
                    .and_then(|(reuse, proof)| proof.key(reuse, &context));
                if let Some((reuse, key)) = reuse.zip(key)
                    && reuse.reuse_ranges(key, output, &ranges)
                {
                    return Ok(());
                }
                let tracked = reuse.map(|_| context.sections.tracking());
                let current_context = bald_macho_reloc::RelocContext {
                    sections: tracked.as_ref().unwrap_or(context.sections),
                    ..context
                };
                output[range.clone()].copy_from_slice(bytes);
                match arch {
                    Arch::Arm64 => apply_relocs_arm64(
                        output,
                        &current_context,
                        object_index,
                        section_index,
                        placement,
                    ),
                    Arch::X86_64 => apply_relocs_x86_64(
                        output,
                        &current_context,
                        object_index,
                        section_index,
                        placement,
                    ),
                }?;
                if let Some((reuse, proof)) = reuse.zip(proof.as_ref()) {
                    proof.record(
                        reuse,
                        &context,
                        &current_context.sections.queries(),
                        output,
                        &ranges,
                    );
                }
                Ok(())
            },
        )?;
    }

    if optimize_hints && arch == Arch::Arm64 {
        // A folded code atom is placed at its representative, where
        // another object's hints also write: keep those links serial.
        let parallel = folds
            .keys()
            .all(|atom| !objects[atom.object().index()].sections[atom.section().index()].is_code());
        let weak_slots: FxHashSet<u64> = (imports.local_got.iter())
            .filter(|(name, _)| weak_defs.contains(name))
            .map(|(_, &address)| address)
            .collect();
        let rebased_slots: FxHashSet<u64> = (rebased_got.iter().copied())
            .filter(|address| !weak_slots.contains(address))
            .collect();
        apply_optimization_hints_arm64(
            output,
            sections,
            placements,
            objects,
            &rebased_slots,
            parallel,
        );
    }
    rewrite_tls_descriptor_offsets(output, sections)
}

/// A local GOT slot cannot stand for a thread-local variable: lld refuses
/// a GOT load of one ("GOT_LOAD relocation requires that symbol _tv not be
/// thread-local"), and the slot would hold the descriptor's address. Only an
/// image with descriptors looks at its local slots.
fn check_tlv_got(
    sections: &[OutSec],
    objects: &[MachoObject<'_>],
    object_names: &ObjectNames,
    globals: &FxHashMap<NameId, Def>,
    imports: &Imports,
) -> Result<()> {
    if !sections
        .iter()
        .any(|section| section.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        return Ok(());
    }
    let is_tlv = |object: ObjectId, section: InputSectionId| {
        objects[object.index()].sections[section.index()].sect_type() == S_THREAD_LOCAL_VARIABLES
    };
    let by_name = (imports.local_got.keys())
        .filter_map(|&name| match globals.get(&name) {
            Some(&Def::Section { obj, sect, .. }) if is_tlv(obj, sect) => Some((name, obj)),
            _ => None,
        })
        .min()
        .and_then(|(name, object)| {
            // Error path only: find the defining object's symbol of the name.
            (0..objects[object.index()].symbols.len()).find_map(|symbol| {
                let id = bald_macho_ids::InputSymbolId::new(
                    object,
                    bald_macho_ids::SymbolId::from_usize_unchecked(symbol),
                );
                (object_names.get(id) == name).then_some((object.index(), symbol))
            })
        });
    let by_symbol = (imports.local_got_symbol.keys())
        .filter(|id| {
            let object = &objects[id.object().index()];
            object.symbols[id.symbol().index()].is_defined_sect()
                && is_tlv(id.object(), object.sym_sect[id.symbol().index()])
        })
        .min()
        .map(|id| (id.object().index(), id.symbol().index()));
    if let Some((object, symbol)) = by_name.or(by_symbol) {
        let object = &objects[object];
        bail!(
            "{}: GOT relocation requires that symbol {} not be thread-local",
            object.name,
            String::from_utf8_lossy(object.sym_name(&object.symbols[symbol]))
        );
    }
    Ok(())
}

/// Convert each TLS descriptor's linked address into an offset in the TLS
/// template, rejecting foreign sections that overlap that template.
fn rewrite_tls_descriptor_offsets(output: &mut [u8], sections: &[OutSec]) -> Result<()> {
    if !sections
        .iter()
        .any(|section| section.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        return Ok(());
    }
    let tls_span = sections
        .iter()
        .filter_map(|section| {
            matches!(
                section.flags & SECTION_TYPE,
                S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
            )
            .then_some((section.addr, section.addr + section.size))
        })
        .reduce(|(left_base, left_end), (right_base, right_end)| {
            (left_base.min(right_base), left_end.max(right_end))
        });
    let Some((tls_base, tls_end)) = tls_span else {
        return Ok(());
    };
    if let Some(section) = sections.iter().find(|section| {
        section.size > 0
            && !matches!(
                section.flags & SECTION_TYPE,
                S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
            )
            && section.addr < tls_end
            && section.addr + section.size > tls_base
    }) {
        bail!(
            "{},{} lies inside the thread-local span {:#x}..{:#x} — dyld copies \
             that span into every thread's TLS block, so a variable past it \
             would read this section's bytes",
            section.segname,
            section.sectname,
            tls_base,
            tls_end
        );
    }

    for descriptors in sections
        .iter()
        .filter(|section| section.flags & SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        let offset = descriptors.offset as usize;
        let size = descriptors.size as usize;
        let end = offset
            .checked_add(size)
            .filter(|&end| end <= output.len())
            .context("Mach-O TLS descriptor section is outside the output")?;
        let (records, partial) = output[offset..end].as_chunks_mut::<24>();
        // A tlv_descriptor is { thunk, key, offset }: three pointer-sized words.
        for record in records {
            let mut field = bald_output_field::Field::<8>::at(record, 16)
                .context("truncated Mach-O TLS descriptor")?;
            let value = field.read_le();
            // A zero-sized variable may start where the template ends.
            if value >= tls_base && value <= tls_end {
                field.write_le(value - tls_base);
            }
        }
        if !partial.is_empty() {
            bail!("Mach-O TLS descriptor section has a partial descriptor");
        }
    }
    Ok(())
}

pub struct UnwindInput<'a> {
    pub arch: Arch,
    pub output: &'a mut [u8],
    pub sections: &'a [OutSec],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub imports: &'a Imports,
    pub object_names: &'a ObjectNames,
    pub personality_indices: &'a FxHashMap<SymbolKey, PersonalityId>,
    pub unwind_section: Option<OutputSectionId>,
    pub base: u64,
}

/// Each FDE in the output `__eh_frame`, by function address, the last FDE
/// winning for an address. Every input's part starts a run of whole
/// records, so the parts are read in parallel; walking the section's record
/// chain on one thread was most of writing unwind info.
fn fde_offsets(bytes: &[u8], section: &OutSec) -> Vec<Fde> {
    use rayon::prelude::*;
    let mut starts: Vec<usize> = (section.parts.iter())
        .map(|&(_, offset)| offset as usize)
        .filter(|&offset| offset < bytes.len())
        .collect();
    starts.sort_unstable();
    starts.dedup();
    if starts.first() != Some(&0) {
        starts.insert(0, 0);
    }
    let runs: Vec<Vec<(Fde, usize)>> = (0..starts.len())
        .into_par_iter()
        .map(|run| {
            let start = starts[run];
            let end = starts.get(run + 1).copied().unwrap_or(bytes.len());
            bald_macho_unwind::fde_offsets(&bytes[start..end], section.addr + start as u64)
                .into_iter()
                .enumerate()
                .map(|(index, fde)| {
                    let offset = fde.offset + start as u32;
                    (Fde { offset, ..fde }, index)
                })
                .collect()
        })
        .collect();
    let mut all: Vec<(Fde, usize, usize)> = (runs.into_iter().enumerate())
        .flat_map(|(run, entries)| {
            entries
                .into_iter()
                .map(move |(fde, index)| (fde, run, index))
        })
        .collect();
    // By address, then section order, keeping each address's last FDE.
    all.par_sort_unstable_by_key(|&(fde, run, index)| (fde.address, run, index));
    let mut out: Vec<Fde> = Vec::with_capacity(all.len());
    for (fde, _, _) in all {
        match out.last_mut() {
            Some(last) if last.address == fde.address => *last = fde,
            _ => out.push(fde),
        }
    }
    out
}

pub fn write_unwind(input: UnwindInput<'_>) -> Result<()> {
    let UnwindInput {
        arch,
        output,
        sections,
        placements,
        objects,
        imports,
        object_names,
        personality_indices,
        unwind_section,
        base,
    } = input;
    let Some(unwind_section) = unwind_section else {
        return Ok(());
    };
    // pc_begin is meaningful only after relocation, so read FDEs from the
    // output __eh_frame section rather than the original objects.
    let fde_offsets: Vec<Fde> = sections
        .iter()
        .find(|section| section.sectname == "__eh_frame" && !section.zerofill)
        .map(|section| -> Result<_> {
            let offset = usize::try_from(section.offset)
                .context("Mach-O __eh_frame offset exceeds usize")?;
            let size =
                usize::try_from(section.size).context("Mach-O __eh_frame size exceeds usize")?;
            let end = offset
                .checked_add(size)
                .context("Mach-O __eh_frame range overflows usize")?;
            let bytes = output
                .get(offset..end)
                .context("Mach-O __eh_frame range exceeds the image")?;
            Ok(fde_offsets(bytes, section))
        })
        .transpose()?
        .unwrap_or_default();
    bald_macho_unwind_write::write_unwind_info(
        output,
        &bald_macho_unwind_write::UnwindInfoInputs {
            arch,
            unwind_sec: unwind_section,
            out_secs: sections,
            placements,
            objects,
            imports,
            object_names,
            personality_indices,
            fde_offsets: &fde_offsets,
            base,
        },
    )
}
