//! Emit signing records; content owners materialize compressed implicit addends.
use anyhow::{Context as _, Result, ensure};
use bald_aarch64_pauth_records::{Context, collect};
use bald_aarch64_pauth_relocs::R_AARCH64_AUTH_IRELATIVE;

pub fn write(output: &mut [u8], context: Context<'_, '_>) -> Result<()> {
    let Some(auth) = &context.got.auth else {
        return Ok(());
    };
    let mut records = collect(context)?;
    let mut packed = Vec::new();
    records.retain(|record| {
        if auth
            .packing
            .as_ref()
            .is_some_and(|plan| plan.addends.contains_key(&record.source))
        {
            packed.push(record.place);
            false
        } else {
            true
        }
    });
    if let Some(index) = auth.packed_section {
        let section = &context.outsecs[index];
        if !section.is_nobits() {
            let words = bald_elf_relr::encode_relr_words(&mut packed, 8);
            ensure!(
                words.len() as u64 * 8 <= section.size,
                "PAuth RELR table exceeds reservation"
            );
            let start = section.offset.get() as usize;
            let bytes = output
                .get_mut(start..start + section.size as usize)
                .context("PAuth RELR table exceeds output")?;
            for (index, word) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                let value = words.get(index).copied().unwrap_or(1);
                word.copy_from_slice(&if context.arch.big_endian() {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                });
            }
        }
    }
    ensure!(
        records.len() as u64 == auth.count(),
        "PAuth signing relocation count mismatch"
    );
    let Some(index) = auth.section else {
        ensure!(
            records.is_empty(),
            "PAuth RELA records have no output section"
        );
        return Ok(());
    };
    let section = &context.outsecs[index];
    if section.is_nobits() {
        return Ok(());
    }
    let size = auth
        .count()
        .checked_mul(24)
        .context("PAuth signing table size overflow")?;
    let first = section
        .size
        .checked_sub(size)
        .context("PAuth signing table exceeds relocation section")?;
    let start = section
        .offset
        .get()
        .checked_add(first)
        .context("PAuth signing table offset overflow")? as usize;
    records.sort_by_key(|record| record.kind == R_AARCH64_AUTH_IRELATIVE);
    // Dynamic tables are staged LE; their owner swaps the complete table.
    let big = context.arch.big_endian() && context.dynamic.is_none();
    let mut offset = start;
    for record in records {
        let end = offset
            .checked_add(24)
            .filter(|&end| end <= output.len())
            .context("PAuth relocation write exceeds output")?;
        for (at, value) in [
            (0, record.place),
            (8, (u64::from(record.symbol) << 32) | u64::from(record.kind)),
            (16, record.addend as u64),
        ] {
            output[offset + at..offset + at + 8].copy_from_slice(&if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            });
        }
        offset = end;
    }
    Ok(())
}
