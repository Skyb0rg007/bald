use anyhow::{Result, bail};

use bald_macho_core::{Arch, MachoPlacements};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, OutputSectionId, OutputSymbolId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_rel_support::{OutSect, field_is_plain_integer, is_subtractor};
use bald_macho_types::{ARM64_RELOC_ADDEND, RelocationInfo};
use bald_ragged_table::RaggedTable;

use crate::reachability::Reachability;

#[expect(
    clippy::too_many_arguments,
    reason = "partial relocation dependencies remain explicit"
)]
pub(super) fn rewrite(
    objects: &[MachoObject],
    arch: Arch,
    live: &Reachability,
    place: &MachoPlacements,
    out: &mut [OutSect],
    out_number: &[u32],
    symbol_map: &RaggedTable<Option<OutputSymbolId>>,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<()> {
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices_unchecked(object_index, section_index);
            let Some(placement) = place.get(atom) else {
                continue;
            };
            for relocation in &section.relocs {
                let Some(within) = live.carved_offset(atom, relocation.r_address as u64) else {
                    continue;
                };
                let address = placement.offset + within;
                let self_delta = (out[placement.out_sec.index()].addr + address)
                    .wrapping_sub(section.addr.wrapping_add(relocation.r_address as u64));
                let Ok(r_address) = i32::try_from(address) else {
                    bail!(
                        "-r output section ({},{}) exceeds 2 GiB; relocation offsets cannot address it",
                        section.segname,
                        section.sectname,
                    );
                };
                let relocation_type = relocation.r_type();
                if arch == Arch::Arm64 && relocation_type == ARM64_RELOC_ADDEND {
                    out[placement.out_sec.index()].relocs.push(RelocationInfo {
                        r_address,
                        r_info: relocation.r_info,
                    });
                    continue;
                }
                if relocation.is_extern() {
                    rewrite_external(
                        object,
                        ObjectId::from_usize_unchecked(object_index),
                        section,
                        relocation,
                        r_address,
                        symbol_map,
                        &mut out[placement.out_sec.index()],
                        reuse,
                    )?;
                    continue;
                }
                rewrite_section(
                    SectionRelocation {
                        object,
                        object_index: ObjectId::from_usize_unchecked(object_index),
                        section,
                        relocation,
                        relocation_type,
                        r_address,
                        address,
                        self_delta,
                        output_index: placement.out_sec,
                    },
                    arch,
                    live,
                    place,
                    out_number,
                    out,
                    reuse,
                )?;
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the current symbol mapping and cache are independent inputs"
)]
fn rewrite_external(
    object: &MachoObject,
    object_index: ObjectId,
    section: &MachoSection,
    relocation: &RelocationInfo,
    r_address: i32,
    symbol_map: &RaggedTable<Option<OutputSymbolId>>,
    output: &mut OutSect,
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<()> {
    let symbol_id = SymbolId::from_raw(relocation.symbolnum());
    let Some(new) = symbol_map[object_index.index()]
        .get(symbol_id.index())
        .copied()
        .flatten()
    else {
        bail!(
            "{}: relocation in ({},{}) names symbol {}, which the merged object has no entry for",
            object.name,
            section.segname,
            section.sectname,
            symbol_id.get(),
        );
    };
    let new = new.raw();
    if new > 0x00ff_ffff {
        bail!("-r output has more than 2^24 symbols");
    }
    output.relocs.push(bald_macho_partial_reuse::external(
        *relocation,
        new,
        r_address,
        reuse,
    ));
    Ok(())
}

struct SectionRelocation<'a> {
    object: &'a MachoObject<'a>,
    object_index: ObjectId,
    section: &'a MachoSection,
    relocation: &'a RelocationInfo,
    relocation_type: u8,
    r_address: i32,
    address: u64,
    self_delta: u64,
    output_index: OutputSectionId,
}

fn rewrite_section(
    site: SectionRelocation<'_>,
    arch: Arch,
    live: &Reachability,
    place: &MachoPlacements,
    out_number: &[u32],
    out: &mut [OutSect],
    reuse: Option<&bald_relink_reuse::Session>,
) -> Result<()> {
    let SectionRelocation {
        object,
        object_index,
        section,
        relocation,
        relocation_type,
        r_address,
        address,
        self_delta,
        output_index,
    } = site;
    let Some(target_section_id) = InputSectionId::from_macho_ordinal(relocation.symbolnum()) else {
        bail!(
            "{}: section-based relocation in ({},{}) names section 0",
            object.name,
            section.segname,
            section.sectname,
        );
    };
    let Some(target_section) = object.sections.get(target_section_id.index()) else {
        bail!(
            "{}: section-based relocation in ({},{}) names section {}, which does not exist",
            object.name,
            section.segname,
            section.sectname,
            target_section_id.get() + 1,
        );
    };
    if !field_is_plain_integer(arch, relocation_type) {
        return Err(bald_error::unsupported(format!(
            "{}: section-based relocation type {relocation_type} in ({},{}) is not supported by -r; its addend is encoded in instruction bits and cannot be rebased",
            object.name, section.segname, section.sectname,
        )));
    }
    if live
        .carved_records
        .contains_key(&AtomId::new(object_index, target_section_id))
    {
        bail!(
            "{}: a relocation in ({},{}) points into ({},{}), whose records -r removes individually",
            object.name,
            section.segname,
            section.sectname,
            target_section.segname,
            target_section.sectname,
        );
    }
    let atom = AtomId::new(object_index, target_section_id);
    let target = place.get(atom).or_else(|| {
        let alias = live.debug_aliases.get(&atom)?;
        let mut target = place.get(alias.target)?;
        target.offset = target.offset.wrapping_add_signed(alias.adjustment);
        Some(target)
    });
    let Some(target) = target else {
        bail!(
            "{}: relocation in ({},{}) points into ({},{}), which -r drops",
            object.name,
            section.segname,
            section.sectname,
            target_section.segname,
            target_section.sectname,
        );
    };
    let target_delta = out[target.out_sec.index()]
        .addr
        .wrapping_add(target.offset)
        .wrapping_sub(target_section.addr);
    let field = address as usize;
    let width = relocation.field_width();
    if out[output_index.index()].zerofill || field + width > out[output_index.index()].bytes.len() {
        bail!(
            "{}: relocation at {:#x} in ({},{}) is outside the section",
            object.name,
            relocation.r_address,
            section.segname,
            section.sectname,
        );
    }
    let record = bald_macho_partial_reuse::field(
        &mut out[output_index.index()].bytes[field..field + width],
        target_delta,
        self_delta,
        is_subtractor(arch, relocation_type),
        relocation.pcrel(),
        RelocationInfo {
            r_address,
            r_info: (relocation.r_info & 0xff00_0000) | out_number[target.out_sec.index()],
        },
        reuse,
    );
    out[output_index.index()].relocs.push(record);
    Ok(())
}
