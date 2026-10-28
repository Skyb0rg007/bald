//! PAuth core-info properties in object or loader-facing GNU notes.
use crate::{CoreInfo, PAUTH_PROPERTY};
use anyhow::{Result, ensure};

pub fn core(
    data: &[u8],
    big: bool,
    elf32: bool,
    align: u64,
    lld: bool,
) -> Result<Option<CoreInfo>> {
    let mut core = None;
    for (kind, bytes) in bald_elf_property_read::read_in(data, big, elf32, align, lld, |_, _| true)
        .map_err(anyhow::Error::msg)?
    {
        if kind != PAUTH_PROPERTY {
            continue;
        }
        ensure!(
            bytes.len() == 16 && core.is_none(),
            "GNU_PROPERTY_AARCH64_FEATURE_PAUTH requires one 16-byte core-info record"
        );
        let word = |bytes: &[u8]| {
            if big {
                u64::from_be_bytes(bytes.try_into().unwrap())
            } else {
                u64::from_le_bytes(bytes.try_into().unwrap())
            }
        };
        core = Some(CoreInfo {
            platform: word(&bytes[..8]),
            schema: word(&bytes[8..]),
        });
    }
    Ok(core)
}
