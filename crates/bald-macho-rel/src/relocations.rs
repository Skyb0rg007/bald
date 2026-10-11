use anyhow::{Result, bail};

use bald_macho_core::{Arch, MachoPlacements};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, OutputSectionId, OutputSymbolId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_rel_support::{OutSect, field_is_plain_integer, is_subtractor};
use bald_macho_types::{ARM64_RELOC_ADDEND, RelocationInfo};
use bald_ragged_table::RaggedTable;

use crate::reachability::Reachability;

pub(super) fn rewrite(
    objects: &[MachoObject],
    arch: Arch,
    live: &Reachability,
    place: &MachoPlacements,
    out: &mut [OutSect],
    out_number: &[u32],
    symbol_map: &RaggedTable<Option<OutputSymbolId>>,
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
                )?;
            }
        }
    }
    Ok(())
}

fn rewrite_external(
    object: &MachoObject,
    object_index: ObjectId,
    section: &MachoSection,
    relocation: &RelocationInfo,
    r_address: i32,
    symbol_map: &RaggedTable<Option<OutputSymbolId>>,
    output: &mut OutSect,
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
    output.relocs.push(RelocationInfo {
        r_address,
        r_info: (relocation.r_info & 0xff00_0000) | new,
    });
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
    let Some(target) = place.get(AtomId::new(object_index, target_section_id)) else {
        bail!(
            "{}: relocation in ({},{}) points into ({},{}), which -r drops",
            object.name,
            section.segname,
            section.sectname,
            target_section.segname,
            target_section.sectname,
        );
    };
    let target_delta =
        (out[target.out_sec.index()].addr + target.offset).wrapping_sub(target_section.addr);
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
    let mut value = bald_macho_core::read_field(&out[output_index.index()].bytes, field, width);
    if is_subtractor(arch, relocation_type) {
        value = value.wrapping_sub(target_delta);
    } else {
        value = value.wrapping_add(target_delta);
    }
    if relocation.pcrel() {
        value = value.wrapping_sub(self_delta);
    }
    bald_macho_core::write_field(&mut out[output_index.index()].bytes, field, width, value);
    out[output_index.index()].relocs.push(RelocationInfo {
        r_address,
        r_info: (relocation.r_info & 0xff00_0000) | out_number[target.out_sec.index()],
    });
    Ok(())
}
