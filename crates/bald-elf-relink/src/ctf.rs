//! CTF source identities can name private dictionaries and merged CUs.
use anyhow::{Context as _, Result, ensure};
use bald_input_load::InputContext;

pub fn prepare(context: &InputContext<'_>, renamed: &[(String, String)]) -> Result<()> {
    bald_elf_ctf::relink::invalidate_labels(context)?;
    match bald_elf_ctf::relink::renamed_source(context, renamed) {
        Ok(Some(active)) => ensure!(!active, "renamed CTF source needs dictionary regeneration"),
        Ok(None) => ensure!(!output_has_ctf(context)?, "missing CTF rename provenance"),
        Err(error) => return Err(error),
    }
    Ok(())
}

fn output_has_ctf(context: &InputContext<'_>) -> Result<bool> {
    let file = std::fs::File::open(context.cache_read().output_path().context("missing CTF output")?)?;
    // SAFETY: the admitted rename proof authenticated this output; this local
    // read-only mapping drops before the executable's write lease is acquired.
    let image = unsafe { memmap2::Mmap::map(&file) }?;
    let (header, sections) = bald_elf_image_headers::section_table(&image)?;
    let names = if header.names_index == u16::MAX {
        sections.first().context("missing CTF section table")?.sh_link as usize
    } else {
        header.names_index as usize
    };
    let names = sections.get(names).context("invalid CTF section names")?;
    ensure!(names.sh_type == bald_elf_types::SHT_STRTAB, "invalid CTF section name table");
    let range = usize::try_from(names.sh_offset)?
        ..usize::try_from(names.sh_offset.checked_add(names.sh_size).context("CTF name range overflow")?)?;
    let names = image.get(range).context("invalid CTF name range")?;
    for section in sections {
        let tail = names.get(section.sh_name as usize..).context("invalid CTF section name")?;
        let end = tail.iter().position(|&byte| byte == 0).context("unterminated CTF section name")?;
        if section.sh_size == 0 || section.sh_type == bald_elf_types::SHT_NOBITS {
            continue;
        }
        // A script may rename the dictionary's output section. Native CTF
        // retains its wire magic; a compressed section is ambiguous without
        // provenance, so conservatively refresh it as well.
        if &tail[..end] == b".ctf" || section.sh_flags & bald_elf_types::SHF_COMPRESSED != 0 {
            return Ok(true);
        }
        let start = usize::try_from(section.sh_offset)?;
        let prefix = image.get(start..start.checked_add(8).context("CTF prefix overflow")?);
        if prefix.is_some_and(|bytes| {
            matches!(&bytes[..2], [0xf2, 0xdf] | [0xdf, 0xf2])
                || bytes == 0x8b47_f2a4_d762_3eebu64.to_le_bytes()
                || bytes == 0x8b47_f2a4_d762_3eebu64.to_be_bytes()
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}
