//! Refresh the rare data fields patched before linker-made CODE was finalized.
use anyhow::{Context as _, Result};
use bald_wasm_compress::compress::locations::Locations;
use bald_wasm_patch::{FunctionOffsets, Patcher};
use bald_wasm_segments::segments::{AddressIndex, Output};

pub fn refresh(
    segments: &mut [Output<'_>],
    patcher: &Patcher<'_, '_>,
    locations: &Locations,
    offsets: FunctionOffsets,
) -> Result<()> {
    if offsets.is_empty() {
        return Ok(());
    }
    let index = AddressIndex::new(segments);
    for (oi, di, relocation) in offsets {
        let target = patcher.resolve((oi, relocation.index()));
        let object = &patcher.objects[target.0];
        let ci = object.symbols[target.1].index as usize - object.imports.len();
        let location = locations.get((target.0, ci)).context("missing final function offset")?;
        let value = location.relocation_address(relocation.addend)?;
        let address = patcher.data_addrs[oi][di]
            .context("missing function-offset data address")?
            .checked_add(relocation.offset as u64)
            .context("function-offset data address overflow")?;
        let segment = &mut segments[index.containing(address).context("missing function-offset data segment")?];
        let at = usize::try_from(address - segment.runtime.address)?;
        let bytes = segment.bytes.to_mut();
        let field = bytes
            .get_mut(at..at.checked_add(relocation.width()).context("function-offset range overflow")?)
            .context("function-offset field exceeds data segment")?;
        relocation.write_value(field, if relocation.width() == 4 { value & u64::from(u32::MAX) } else { value })?;
    }
    Ok(())
}
