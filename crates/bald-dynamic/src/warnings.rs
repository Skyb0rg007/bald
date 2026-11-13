use anyhow::Result;
use bald_elf_abi::{Ehdr, Shdr};
use bald_elf_types::SHT_NOBITS;
use bald_input_storage::LinkStorage;
#[derive(Clone, Copy)]
pub(super) struct Sections<'link> {
    pub osabi: u8,
    pub has_common: bool,
    pub headers: &'link [Shdr],
    pub warnings: &'link [(&'link [u8], &'link [u8])],
    /// `.gnu.hash` lookups equivalent to `defs`, where the table covers them.
    pub lookup: Option<bald_dso_gnu_hash::Lookup<'link>>,
}
/// Keep optional diagnostics outside the hot DSO record, with its existing
/// headers. Libraries without warning names need no per-section name scan.
pub(super) fn sections<'link>(
    storage: &'link LinkStorage,
    data: &'link [u8],
    headers: &'link [Shdr],
    ehdr: &Ehdr,
    lld: bool,
    has_common: bool,
    lookup: Option<bald_dso_gnu_hash::Lookup<'link>>,
) -> Result<&'link Sections<'link>> {
    let mut warnings = Vec::new();
    let names = if ehdr.e_shstrndx == 0xffff {
        headers.first().map_or(0, |header| header.sh_link as usize)
    } else {
        ehdr.e_shstrndx as usize
    };
    let strings = headers.get(names).and_then(|header| {
        let start = usize::try_from(header.sh_offset).ok()?;
        data.get(start..start.checked_add(usize::try_from(header.sh_size).ok()?)?)
    });
    if !lld
        && let Some(strings) = strings
        && memchr::memmem::find(strings, b".gnu.warning.").is_some()
    {
        for header in headers {
            let Some(symbol) =
                super::c_str(strings, header.sh_name as u64).and_then(|name| name.strip_prefix(b".gnu.warning."))
            else {
                continue;
            };
            if header.sh_type != SHT_NOBITS {
                let text =
                    super::cast_slice(data, header.sh_offset, usize::try_from(header.sh_size)?, "GNU warning section")?;
                warnings.push((symbol, text));
            }
        }
    }
    Ok(storage.with_arena(|arena| {
        let warnings = arena.copy_slice(&warnings);
        &arena.slice(1, Sections { headers, warnings, osabi: ehdr.e_ident[7], has_common, lookup })[0]
    }))
}
