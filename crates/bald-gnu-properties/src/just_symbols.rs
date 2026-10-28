//! GNU donor contracts participate even though none of their sections link.
use crate::metadata;
use anyhow::{Context, Result, bail};
use bald_aarch64_build_attributes::{CoreInfo, elf};

pub struct Donor<'a> {
    pub name: &'a str,
    pub properties: Vec<(u32, u32)>,
    pub pauth: Option<CoreInfo>,
}

/// LLD skips donor sections entirely. GNU reads their property notes and
/// required architecture attributes as it does those of regular objects.
pub fn read<'a>(
    paths: &'a [String],
    lld: bool,
    aarch64: bool,
    four_byte: impl Fn(u32) -> bool + Copy,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> Result<Vec<Donor<'a>>> {
    paths
        .iter()
        .map(|path| {
            let mut donor = Donor {
                name: path,
                properties: Vec::new(),
                pauth: None,
            };
            if lld {
                return Ok(donor);
            }
            let Ok(data) = std::fs::read(path) else {
                return Ok(donor);
            };
            let pauth = aarch64 && elf::is_aarch64(&data);
            if let Some((note, align, big, elf32)) = elf::section(&data, b".note.gnu.property") {
                match metadata::read(note, big, elf32, align, false, four_byte, pauth) {
                    Ok((words, metadata)) => {
                        donor.properties = words;
                        donor.pauth = metadata.pauth;
                    }
                    Err(corrupt) if pauth && corrupt.contains("PAUTH") => {
                        bail!("{path}: {corrupt}")
                    }
                    Err(corrupt) => diagnostics.warn(format_args!("{path}: {corrupt}")),
                }
            }
            if pauth {
                donor.pauth = elf::attributes_core(&data, donor.pauth)
                    .with_context(|| format!("{path}: invalid AArch64 PAuth metadata"))?;
            }
            Ok(donor)
        })
        .collect()
}
