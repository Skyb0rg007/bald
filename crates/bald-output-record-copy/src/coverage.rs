//! Geometry and completion checks for a wholly rewritten relative prefix.
use anyhow::{Context, Result, ensure};
use bald_address_domains::FileOffset;
use bald_layout_types::Layout;

fn expected_end((start, count, stride): (u64, u64, usize)) -> Result<u64> {
    let bytes = count
        .checked_mul(stride as u64)
        .context("relative prefix size overflows")?;
    start
        .checked_add(bytes)
        .context("relative prefix end overflows")
}

/// Only the contiguous relative prefix is retained; symbolic records, gaps,
/// reserved words and all other synthetic ranges still start from zeros.
/// The writer must call `check_end` after its per-file and GOT relative runs.
pub fn plan(layout: &Layout<'_>) -> Result<Option<(u64, u64)>> {
    if layout.target.arch.is_32bit() {
        return Ok(None);
    }
    let Some(dynamic) = layout.dynamic.info.as_ref() else {
        return Ok(None);
    };
    let Some(id) = dynamic.layout.rela_dyn_sec else {
        return Ok(None);
    };
    let count = dynamic.layout.relacount;
    if count == 0 {
        return Ok(None);
    }
    let section = layout
        .sections
        .outsecs
        .get(id.index())
        .context("relative prefix has no output section")?;
    let end = expected_end((
        section.offset.get(),
        count,
        layout.target.arch.reloc_entry_size() as usize,
    ))?;
    ensure!(
        FileOffset::new(end) - section.offset <= section.size && end <= layout.image.file_data_end,
        "relative prefix exceeds its output section or file data"
    );
    Ok(Some((section.offset.get(), end)))
}

/// Refuse to publish a retained prefix unless every promised byte was written.
/// All runs append in order; equality of their final end proves full coverage.
pub fn check_end(prefix: (u64, u64, usize), actual: usize) -> Result<()> {
    let expected = expected_end(prefix)?;
    ensure!(
        actual as u64 == expected,
        "relative prefix writer ended at {actual:#x}, expected {expected:#x}"
    );
    Ok(())
}

/// The generated EH region is retained only when its writer takes responsibility
/// for both complete records and zero-filled holes. Selection is made once.
pub fn unwind_plan(layout: &Layout<'_>, selected: bool) -> Result<Option<(u64, u64)>> {
    if !selected {
        return Ok(None);
    }
    let Some(id) = layout.synthetic.eh_sec else {
        return Ok(None);
    };
    let eh = &layout.synthetic.eh;
    let section = layout
        .sections
        .outsecs
        .get(id.index())
        .context("EH has no output section")?;
    let within = eh
        .base
        .checked_add(eh.size)
        .context("EH extent overflows")?;
    ensure!(
        within <= section.size,
        "EH extent exceeds its output section"
    );
    let start = section
        .offset
        .checked_add(eh.base)
        .context("EH offset overflows")?;
    let end = start
        .checked_add(eh.size)
        .context("EH file range overflows")?;
    ensure!(
        end <= FileOffset::new(layout.image.file_data_end),
        "EH exceeds output file data"
    );
    Ok((start < end).then_some((start.get(), end.get())))
}

#[cfg(test)]
mod tests {
    use super::{check_end, expected_end};
    #[test]
    fn completion_requires_every_record_and_rejects_overflow() {
        for stride in [8, 12, 24] {
            for count in [0, 1, 171, 303536] {
                let prefix = (18200, count, stride);
                let end = expected_end(prefix).unwrap();
                assert!(check_end(prefix, end as usize).is_ok());
                assert!(check_end(prefix, end as usize + 1).is_err());
                assert!(check_end(prefix, end as usize - 1).is_err());
            }
        }
        assert!(expected_end((0, u64::MAX, 24)).is_err());
        assert!(expected_end((u64::MAX, 1, 24)).is_err());
    }
}
