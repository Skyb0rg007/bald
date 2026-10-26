//! Avoid publishing a symbol index which hides unindexed compilation units.
mod assembler;
use anyhow::Result;
use bald_dwarf_read::Reader;
use bald_output_gdb_inputs::InputPubs;
use bald_output_gdb_units::{DebugSections, units};
use rustc_hash::FxHashSet;

/// Empty symbol indexes let GDB fall back to DWARF. Nonempty ones must cover
/// every CU that can contribute indexed names, including empty pub tables:
/// symbols alone cannot prove coverage. Flat label-only assembler units can
/// instead prove that they have no indexable DIEs.
pub fn complete(sections: &DebugSections<'_>, input: Option<&InputPubs<'_>>) -> Result<bool> {
    let empty = input.map_or_else(
        || sections.pubnames.is_empty() && sections.pubtypes.is_empty(),
        InputPubs::is_empty,
    );
    Ok(empty || missing(sections, input)?.is_empty())
}

/// Compilation units requiring additional name discovery before publication.
pub fn missing(
    sections: &DebugSections<'_>,
    input: Option<&InputPubs<'_>>,
) -> Result<Vec<bald_output_gdb_units::Unit>> {
    let offsets = |types: bool| -> Result<FxHashSet<u64>> {
        let pubs = if let Some(input) = input {
            (if types { &input.types } else { &input.names })
                .iter()
                .map(|unit| (unit.bytes, Some(unit.unit_offset)))
                .collect()
        } else {
            super::read_pubs(
                if types {
                    sections.pubtypes
                } else {
                    sections.pubnames
                },
                sections.endian,
            )?
        };
        pubs.into_iter()
            .map(|(bytes, relocated)| {
                let mut reader = Reader::at(bytes, 0)?.with_endian(sections.endian);
                let width = if reader.u32()? == u32::MAX {
                    reader.u64()?;
                    8
                } else {
                    4
                };
                reader.u16()?;
                let raw = reader.offset(width)?;
                Ok(relocated.unwrap_or(raw))
            })
            .collect()
    };
    let names = offsets(false)?;
    let types = offsets(true)?;
    Ok(units(sections.info, false, sections.endian)?
        .into_iter()
        .filter(|unit| unit.type_signature.is_none())
        .filter(|unit| {
            !(names.contains(&unit.offset) && types.contains(&unit.offset))
                && !assembler::label_only_assembler(sections, unit)
        })
        .collect())
}
