//! Loaded output sections may not share file bytes: one would overwrite the
//! other. lld reports this first among its section checks; a `PHDRS`
//! segment can otherwise map OVERLAY members to the same file range.
#![forbid(clippy::pub_use)]
use bald_layout_merge_types::OutputSection;

/// Fail when two of `loaded` (sections with file contents) overlap in the
/// file. Reorders `loaded` by file offset.
pub fn check(loaded: &mut [&OutputSection]) -> anyhow::Result<()> {
    loaded.sort_by_key(|section| section.offset);
    let Some(pair) = loaded.windows(2).find(|pair| pair[1].offset.get() < pair[0].offset.get() + pair[0].size) else {
        return Ok(());
    };
    let range = |s: &OutputSection| format!("[{:#x}, {:#x}]", s.offset.get(), s.offset.get() + s.size - 1);
    let (first, second) = (pair[0].name.escape_ascii(), pair[1].name.escape_ascii());
    Err(bald_error::invalid_invocation(format!(
        "section {first} file range overlaps with {second}\n>>> {first} range is {}\n>>> {second} range is {}",
        range(pair[0]),
        range(pair[1]),
    )))
}
