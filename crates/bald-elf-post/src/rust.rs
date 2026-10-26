//! Direct Rust name discovery is deliberately outside retained index reuse.
//! Every fallback rebuild reads its current string sections and serializes
//! while its synthetic contributions are alive. Existing GNU-only plans keep
//! their dependency keys and zero-copy path.
use anyhow::{Context, Result};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::Reader;
use bald_output_gdb_inputs::{InputPubs, PubUnit};
use bald_output_gdb_units::{DebugSections, Unit};

pub(super) enum Supplement {
    Complete(Vec<u8>),
    Declined(String),
}

fn output_units(section: &[u8], endian: Endian) -> Result<Vec<PubUnit<'_>>> {
    bald_output_gdb_index::read_pubs(section, endian)?
        .into_iter()
        .map(|(bytes, _)| {
            let mut reader = Reader::at(bytes, 0)?.with_endian(endian);
            let width = if reader.u32()? == u32::MAX {
                reader.u64()?;
                8
            } else {
                4
            };
            reader.u16()?;
            Ok(PubUnit {
                bytes,
                unit_offset: reader.offset(width)?,
            })
        })
        .collect()
}

pub(super) fn supplement(
    sections: &DebugSections<'_>,
    missing: &[Unit],
    image: &[u8],
    input: Option<&InputPubs<'_>>,
    hint: &(dyn Fn(usize) + Sync),
) -> Result<Supplement> {
    let strings = super::debug_section(image, b".debug_str")?.unwrap_or_default();
    let offsets = super::debug_section(image, b".debug_str_offsets")?.unwrap_or_default();
    let line_strings = super::debug_section(image, b".debug_line_str")?.unwrap_or_default();
    let lines = super::debug_section(image, b".debug_line")?.unwrap_or_default();
    let discovered = bald_output_gdb_rust::discover(
        sections,
        &bald_output_gdb_rust::Strings {
            strings: &strings,
            offsets: &offsets,
            line_strings: &line_strings,
            lines: &lines,
        },
        missing,
    )?;
    let extra = match discovered {
        bald_output_gdb_rust::Discovery::Complete(extra) => extra,
        bald_output_gdb_rust::Discovery::Unsupported(reason) => {
            return Ok(Supplement::Declined(reason));
        }
    };
    let mut pubs = match input {
        Some(input) => InputPubs {
            names: input.names.clone(),
            types: input.types.clone(),
        },
        None => InputPubs {
            names: output_units(sections.pubnames, sections.endian)?,
            types: output_units(sections.pubtypes, sections.endian)?,
        },
    };
    for unit in &extra {
        pubs.names.push(PubUnit {
            bytes: &unit.names,
            unit_offset: unit.unit_offset,
        });
        pubs.types.push(PubUnit {
            bytes: &unit.types,
            unit_offset: unit.unit_offset,
        });
    }
    // No retained plan can omit these additional string-section dependencies.
    let index = bald_output_gdb_index::prepare(sections, Some(&pubs), hint)?
        .context("Rust supplement has no compilation units")?;
    Ok(Supplement::Complete(index.into_vec()))
}
