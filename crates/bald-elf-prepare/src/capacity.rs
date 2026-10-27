//! Fallible compact-ID capacity bounds established before layout construction.
use anyhow::{Context, Result};

/// Prove the aggregate compact-ID bounds once, before GC, ICF, merge
/// processing, and layout start constructing IDs in their hot loops.
///
/// Every ordinary output section originates in an input or script command.
/// Synthetic sections are a fixed family; keep a deliberately generous
/// reserve so additions do not require touching this proof. `--emit-relocs`
/// can add at most one relocation section per pre-existing output section.
pub fn validate(
    files: &[bald_input_types::FileRef<'_>],
    script: Option<&bald_script_sections::Sections>,
    emit_relocs: bool,
) -> Result<()> {
    let input_sections = files.iter().try_fold(0u64, |total, file| {
        total.checked_add(file.sections.len() as u64)
    });
    let input_sections = input_sections.context("input-section count overflows u64")?;
    let script_commands = script.map_or(0, |script| script.commands().len() as u64);
    validate_elf_id_counts(input_sections, script_commands, emit_relocs)
}
fn validate_elf_id_counts(
    input_sections: u64,
    script_commands: u64,
    emit_relocs: bool,
) -> Result<()> {
    const SYNTHETIC_OUTPUT_SECTION_RESERVE: u64 = 256;
    if u32::try_from(input_sections).is_err() {
        return Err(bald_error::unsupported(
            "aggregate input-section count exceeds u32",
        ));
    }
    let mut output_bound = input_sections
        .checked_add(script_commands)
        .and_then(|count| count.checked_add(SYNTHETIC_OUTPUT_SECTION_RESERVE))
        .ok_or_else(|| bald_error::unsupported("output-section capacity bound overflows u64"))?;
    if emit_relocs {
        output_bound = output_bound.checked_mul(2).ok_or_else(|| {
            bald_error::unsupported("output-section capacity bound overflows u64")
        })?;
    }
    if output_bound > bald_layout_placement::PlacementTarget::OUTPUT_SECTION_CAPACITY {
        return Err(bald_error::unsupported(
            "potential output-section count exceeds compact placement capacity",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod capacity_tests {
    use super::validate_elf_id_counts;
    fn category(error: anyhow::Error) -> bald_error::ErrorKind {
        bald_error::categorize(bald_error::ErrorKind::MalformedInput, error).kind()
    }
    #[test]
    fn aggregate_id_limits_are_fallible() {
        assert!(validate_elf_id_counts(1_000, 100, true).is_ok());
        assert_eq!(
            category(validate_elf_id_counts(u64::from(u32::MAX) + 1, 0, false).unwrap_err()),
            bald_error::ErrorKind::UnsupportedFeature
        );
        assert!(validate_elf_id_counts(u64::from(u32::MAX) / 2, 0, true).is_err());
        assert!(
            validate_elf_id_counts(
                bald_layout_placement::PlacementTarget::OUTPUT_SECTION_CAPACITY,
                0,
                false
            )
            .is_err()
        );
    }
}
