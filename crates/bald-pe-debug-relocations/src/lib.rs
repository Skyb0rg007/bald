//! COFF relocations applied to CodeView data, including synthetic targets.
use anyhow::{Context as _, Result};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECTION,
    IMAGE_REL_I386_DIR32NB, IMAGE_REL_I386_SECREL, IMAGE_REL_I386_SECTION, Reloc,
};
use bald_error::implementation::integer_context as int_context;
use bald_output_field::Field;
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, NO_RVA, OutSec, Placement, RelocTarget};
use bald_pe_write_types::OutputSectionId;

pub type Fallback<'a> = dyn Fn(usize, Reloc) -> Option<RelocTarget> + Sync + 'a;

fn relocation_field<'a, const N: usize>(
    debug: &'a mut [u8],
    at: usize,
    object_name: &str,
    name: &str,
) -> Result<Field<'a, N>> {
    Field::at(debug, at)
        .with_context(|| format!("{object_name}: debug {name} field is out of bounds"))
}

pub struct Context<'a, 'data> {
    pub placements: &'a [Vec<Placement>],
    pub definitions: &'a NameMap<'data, Def>,
    pub local_rvas: &'a [Vec<u64>],
    pub output_sections: &'a [OutSec],
    pub image_base: u64,
    pub fallback: &'a Fallback<'a>,
    pub pe_section_numbers: &'a [u16],
}

impl<'a> Context<'a, '_> {
    /// One object's local symbol RVAs and section placements; `state` names
    /// the consumer in the error for a missing object.
    pub fn object(
        &self,
        object: &CoffObject,
        object_index: usize,
        state: &str,
    ) -> Result<(&'a [u64], &'a [Placement])> {
        let rvas = self.local_rvas.get(object_index).with_context(|| {
            format!(
                "{}: {state} symbol state is missing object {object_index}",
                object.name
            )
        })?;
        let placements = self.placements.get(object_index).with_context(|| {
            format!(
                "{}: {state} placement state is missing object {object_index}",
                object.name
            )
        })?;
        Ok((rvas, placements))
    }
}

pub fn relocate(
    object: &CoffObject,
    section_index: usize,
    debug: &mut [u8],
    object_index: usize,
    context: &Context<'_, '_>,
) -> Result<()> {
    let (local_rvas, placements) = context.object(object, object_index, "debug")?;
    // CodeView emits SECREL/SECTION relocation pairs for the same record and
    // symbol. Keep the immediately preceding resolution so the second half of
    // each pair need not repeat symbol, placement, and definition lookups.
    let mut cached_target = None;
    for reloc in object.relocs(section_index) {
        let target = if let Some((symbol, target)) = cached_target
            && symbol == reloc.symbol
        {
            target
        } else {
            let sym = object.symbols.get(reloc.symbol.index()).with_context(|| {
                format!(
                    "{}: debug relocation names symbol {} but the table has {}",
                    object.name,
                    reloc.symbol.get(),
                    object.symbols.len()
                )
            })?;
            let local_rva = *local_rvas.get(reloc.symbol.index()).with_context(|| {
                format!(
                    "{}: debug symbol state is missing symbol {}",
                    object.name,
                    reloc.symbol.get()
                )
            })?;
            let target = if local_rva != NO_RVA {
                let input = sym
                    .section_number
                    .checked_sub(1)
                    .and_then(|section| usize::try_from(section).ok())
                    .with_context(|| {
                        format!("{}: local debug target has no section", object.name)
                    })?;
                let out = placements
                    .get(input)
                    .with_context(|| {
                        format!(
                            "{}: local debug target names missing section {}",
                            object.name, sym.section_number
                        )
                    })?
                    .out;
                Some(RelocTarget {
                    unresolved: false,
                    absolute: false,
                    rva: local_rva,
                    out: Some(out),
                })
            } else {
                context
                    .definitions
                    .get(object.symbol_name(sym))
                    .map(|d| RelocTarget {
                        unresolved: false,
                        absolute: false,
                        rva: d.rva,
                        out: Some(d.out),
                    })
                    .or_else(|| (context.fallback)(object_index, reloc))
            };
            cached_target = Some((reloc.symbol, target));
            target
        };
        let Some(target) = target else {
            continue;
        };
        let at = reloc.virtual_address as usize;
        let out = target.out.or_else(|| {
            (!target.absolute)
                .then(|| {
                    bald_pe_write_reloc::section_at_rva(
                        context.output_sections,
                        context.pe_section_numbers,
                        target.rva,
                    )
                })
                .flatten()
        });
        let (section_number, section_offset) = match out {
            Some(out) => (
                context.pe_section_numbers[out.index()],
                Some(
                    target
                        .rva
                        .checked_sub(context.output_sections[out.index()].rva)
                        .context("debug relocation target precedes its PE section")?,
                ),
            ),
            None => (
                context
                    .pe_section_numbers
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .wrapping_add(1),
                None,
            ),
        };
        match (object.header.machine, reloc.rtype) {
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECREL)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECREL)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_SECREL) => {
                // MSVC/LLD leave CodeView SECREL addends unchanged for absolutes.
                let Some(section_offset) = section_offset else {
                    continue;
                };
                let mut field = relocation_field::<4>(debug, at, &object.name, "SECREL")?;
                let offset = u32::try_from(section_offset).map_err(|error| {
                    int_context(error, "debug SECREL target offset exceeds 32 bits")
                })?;
                field.write_le(field.read_le().wrapping_add(offset));
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECTION)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECTION)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_SECTION) => {
                let mut field = relocation_field::<2>(debug, at, &object.name, "SECTION")?;
                field.write_le(field.read_le().wrapping_add(section_number));
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB) => {
                let mut field = relocation_field::<4>(debug, at, &object.name, "ADDR32NB")?;
                let addend = field.read_signed_le();
                let value = if target.absolute {
                    field
                        .read_le()
                        .wrapping_add(target.rva.wrapping_sub(context.image_base) as u32)
                } else {
                    u32::try_from(i128::from(target.rva) + i128::from(addend)).map_err(|error| {
                        int_context(error, "debug ADDR32NB relocation value exceeds 32 bits")
                    })?
                };
                field.write_le(value);
            }
            _ => {}
        }
    }
    Ok(())
}

// Retained debug bindings use two impossible output indices for absolute
// values and header addresses. Ordinary definitions keep their compact wire shape.
pub const ABSOLUTE_OUT: u32 = u32::MAX - 1;
pub const HEADER_OUT: u32 = u32::MAX - 2;

pub fn retained(rva: u64, out: OutputSectionId) -> RelocTarget {
    RelocTarget {
        unresolved: false,
        rva,
        absolute: out.get() == ABSOLUTE_OUT,
        out: (out.get() < HEADER_OUT).then_some(out),
    }
}

pub fn record_missing(
    object: &CoffObject<'_>,
    context: &bald_pe_resolve_target::RelocTargetContext<'_, '_>,
    outputs: &[OutSec],
    numbers: &[u16],
    definitions: &mut [Option<(u64, OutputSectionId)>],
) -> Option<()> {
    for (si, _) in object.sections.iter().enumerate() {
        if !matches!(object.section_name_at(si), b".debug$S" | b".debug$F") {
            continue;
        }
        for relocation in object.relocs(si) {
            let index = relocation.symbol.index();
            let definition = definitions.get_mut(index)?;
            if context.local_rvas[index] != NO_RVA || definition.is_some() {
                continue;
            }
            let target = bald_pe_resolve_target::resolve_target(
                object,
                object.symbols.get(index)?,
                relocation.symbol,
                context,
                bald_pe_resolve_target::DiscardedLocal::Winner,
            )
            .ok()?;
            let out = target
                .out
                .or_else(|| {
                    (!target.absolute)
                        .then(|| bald_pe_write_reloc::section_at_rva(outputs, numbers, target.rva))
                        .flatten()
                })
                .unwrap_or_else(|| {
                    OutputSectionId::from_u32(if target.absolute {
                        ABSOLUTE_OUT
                    } else {
                        HEADER_OUT
                    })
                });
            *definition = Some((target.rva, out));
        }
    }
    Some(())
}
