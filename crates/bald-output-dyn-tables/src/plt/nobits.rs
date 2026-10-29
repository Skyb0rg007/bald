//! Independent file streams when a script removes a synthetic stream's bytes.
use super::{Emission, write_payloads};
use anyhow::{Context as _, Result};
use bald_address_domains::FileOffset;
use bald_error::implementation::integer_context as int_context;
use bald_layout_merge_types::OutputSection;

/// Keep addresses for relocation evaluation while redirecting omitted streams
/// into compact scratch. Ordinary links never allocate or copy through here.
#[cold]
#[inline(never)]
pub(super) fn write(
    out: &mut [u8],
    streams: [&OutputSection; 3],
    emission: Emission<'_>,
) -> Result<()> {
    if streams.iter().all(|section| section.is_nobits()) {
        return Ok(());
    }
    let count = emission.layout.symbols.len() as u64;
    let sections = emission.sections;
    let code = sections.header_size
        + count * sections.entry_size
        + if emission.arch.is_ppc64() {
            16 * count + 32
        } else {
            0
        };
    // ELFv1 slots are 24-byte descriptors. Other targets need at most 3
    // reserved words; retaining virtual sizes is unnecessary for omitted data.
    let capacities = [
        code,
        (count + 3) * 24,
        count * emission.arch.reloc_entry_size(),
    ];
    let mut copies = streams.map(Clone::clone);
    let mut spans = [(0usize, 0usize); 3];
    let mut end = 0usize;
    for i in 0..streams.len() {
        if let Some(previous) = (0..i).find(|&j| std::ptr::eq(streams[i], streams[j])) {
            copies[i].offset = copies[previous].offset;
            spans[i] = spans[previous];
            continue;
        }
        let backed = !streams[i].is_nobits();
        let required = (i..streams.len())
            .filter(|&j| std::ptr::eq(streams[i], streams[j]))
            .map(|j| capacities[j])
            .max()
            .unwrap_or(0);
        let capacity = usize::try_from(required.max(if backed { streams[i].size } else { 0 }))
            .map_err(|error| {
                int_context(error, "synthetic PLT stream exceeds host address space")
            })?;
        copies[i].offset = FileOffset::new(end as u64);
        spans[i] = (end, capacity);
        end = end
            .checked_add(capacity)
            .context("synthetic PLT streams exceed host address space")?;
    }
    let mut scratch = vec![0; end];
    // A live section may also contain ordinary input bytes or padding. Preserve
    // those bytes when copying its independently emitted synthetic contents back.
    for i in 0..streams.len() {
        let section = streams[i];
        if section.is_nobits() || (0..i).any(|j| std::ptr::eq(section, streams[j])) {
            continue;
        }
        let begin = section.offset.get() as usize;
        let len = section.size as usize;
        let bytes = out
            .get(begin..begin + len)
            .context("synthetic PLT output range is invalid")?;
        scratch[spans[i].0..spans[i].0 + len].copy_from_slice(bytes);
    }
    write_payloads(&mut scratch, [&copies[0], &copies[1], &copies[2]], emission)?;
    for i in 0..streams.len() {
        let section = streams[i];
        if section.is_nobits() || (0..i).any(|j| std::ptr::eq(section, streams[j])) {
            continue;
        }
        let begin = section.offset.get() as usize;
        let len = section.size as usize;
        out[begin..begin + len].copy_from_slice(&scratch[spans[i].0..spans[i].0 + len]);
    }
    Ok(())
}
