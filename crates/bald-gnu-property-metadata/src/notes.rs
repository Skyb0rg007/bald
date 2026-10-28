//! Validate loader-facing PAuth notes without selecting an output ABI.
use crate::pauth::{CoreInfo, PROPERTY};
use anyhow::Result;

pub fn core(
    data: &[u8],
    big: bool,
    elf32: bool,
    align: u64,
    lld: bool,
) -> Result<Option<CoreInfo>> {
    let mut core = None;
    for (kind, bytes) in
        bald_elf_property_read::read_checked(data, big, elf32, align, lld, |_, _| true)
            .map_err(|error| bald_error::implementation::message(error.message))?
    {
        if kind != PROPERTY {
            continue;
        }
        if core.is_some() {
            return Err(bald_error::implementation::literal(
                "multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH entries are not supported",
            ));
        }
        core = Some(CoreInfo::read(bytes, big).map_err(bald_error::implementation::message)?);
    }
    Ok(core)
}
