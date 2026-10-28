//! Shared libraries retain their own PAuth contracts; validate their loader notes.
use anyhow::{Context, Result, ensure};
use bald_elf_abi::{Ehdr, Phdr};

pub(super) fn validate(data: &[u8], headers: &[Phdr], header: &Ehdr, lld: bool) -> Result<()> {
    if header.e_machine != bald_elf_types::EM_AARCH64 {
        return Ok(());
    }
    let big = header.e_ident[bald_elf_types::EI_TRANSCODED_MSB] == bald_elf_types::ELFDATA2MSB;
    let mut found = false;
    for segment in headers
        .iter()
        .filter(|p| p.p_type == bald_elf_types::PT_GNU_PROPERTY)
    {
        let start =
            usize::try_from(segment.p_offset).context("GNU property offset exceeds usize")?;
        let size = usize::try_from(segment.p_filesz).context("GNU property size exceeds usize")?;
        let end = start
            .checked_add(size)
            .context("GNU property range overflows")?;
        let data = data
            .get(start..end)
            .context("GNU property segment outside DSO")?;
        let core =
            bald_aarch64_build_attributes::notes::core(data, big, false, segment.p_align, lld)?;
        ensure!(
            !found || core.is_none(),
            "multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH entries in DSO"
        );
        found |= core.is_some();
    }
    Ok(())
}
