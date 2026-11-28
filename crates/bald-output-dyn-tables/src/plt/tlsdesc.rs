//! GNU x86-64's descriptor resolver uses one protected GOT word.

use anyhow::{Context as _, Result};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::PltSections;

pub(super) fn position(sections: PltSections, symbols: usize) -> (OutputSectionId, u64) {
    sections.lazy.map_or((sections.code, sections.header_size + symbols as u64 * sections.entry_size), |section| {
        (section, 16 + symbols as u64 * 16)
    })
}

pub(super) fn write(
    out: &mut [u8],
    outsecs: &[OutputSection],
    sections: PltSections,
    symbols: usize,
    slot: u64,
) -> Result<()> {
    let (id, offset) = position(sections, symbols);
    let code = &outsecs[id];
    if code.is_nobits() {
        return Ok(());
    }
    let address = code.addr + offset;
    let link_map = outsecs[sections.got].addr + 8;
    // GNU 2.44 uses endbr64 even without -z ibtplt. The descriptor
    // resolver preserves %rax (the descriptor) while pushing the link map.
    let mut stub = [0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x35, 0, 0, 0, 0, 0xff, 0x25, 0, 0, 0, 0];
    let displacement = |target: u64, next: u64| {
        i32::try_from(target.wrapping_sub(next) as i64).context("TLS resolver RIP-relative operand is out of range")
    };
    Le::put_at(&mut stub, 6, displacement(link_map, address + 10)?);
    Le::put_at(&mut stub, 12, displacement(slot, address + 16)?);
    let start = usize::try_from((code.offset + offset).get()).context("TLS resolver offset exceeds usize")?;
    out.get_mut(start..start + 16).context("TLS resolver exceeds output file")?.copy_from_slice(&stub);
    Ok(())
}
