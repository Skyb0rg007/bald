//! Microsoft COFF archive and short-import reader.

use anyhow::{Context, Result, bail};
use bald_binary_read::{FixedRecord, FixedRecordTable};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

pub const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";
pub const THIN_MAGIC: &[u8] = b"!<thin>\n";

pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(ARCHIVE_MAGIC) || data.starts_with(THIN_MAGIC)
}

pub const IMPORT_TYPE_CODE: u16 = 0;
pub const IMPORT_TYPE_DATA: u16 = 1;
pub const IMPORT_TYPE_CONST: u16 = 2;
pub const IMPORT_NAME_ORDINAL: u16 = 0;
pub const IMPORT_NAME_NAME: u16 = 1;
pub const IMPORT_NAME_NOPREFIX: u16 = 2;
pub const IMPORT_NAME_UNDECORATE: u16 = 3;
pub const IMPORT_NAME_EXPORTAS: u16 = 4;

#[derive(Clone, Debug)]
pub struct ShortImport {
    pub machine: u16,
    pub dll: String,
    pub name: String,
    pub import_name: String,
    pub import_type: u16,
    pub name_type: u16,
    pub ordinal_or_hint: u16,
}

pub enum Member<'a> {
    Coff(&'a [u8]),
    Thin(&'a str),
    Import(&'a [u8]),
    Meta,
}

pub struct Archive<'a> {
    pub members: Vec<(u64, Member<'a>)>,
    pub index: Vec<(&'a [u8], u64)>,
}

impl<'a> Archive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Archive<'a>> {
        if !is_archive(data) {
            bail!("not an archive");
        }
        let mut members = Vec::new();
        let mut index = Vec::new();
        let mut off = ARCHIVE_MAGIC.len();
        let mut linker_member_seen = 0u32;
        let thin = data.starts_with(THIN_MAGIC);
        let mut long_names = &[][..];
        while off < data.len() {
            let Some(header) = FixedRecord::<60>::at(data, off) else {
                bail!("truncated archive member header at {off:#x}");
            };
            let hdr = header.bytes();
            if &hdr[58..60] != b"`\n" {
                bail!("invalid archive member header at {off:#x}");
            }
            let name = std::str::from_utf8(&hdr[0..16])
                .context("archive member name is not ASCII")?
                .trim_end();
            let size_text = std::str::from_utf8(&hdr[48..58])
                .context("archive member size is not ASCII")?
                .trim();
            let size: usize = size_text.parse().with_context(|| {
                format!("invalid archive member size `{size_text}` at {off:#x}")
            })?;
            let body_off = off + 60;
            let external = thin && !matches!(name, "/" | "//" | "/SYM64/" | "");
            let stored_size = if external { 0 } else { size };
            let body = bald_binary_read::slice(data, body_off, stored_size)
                .with_context(|| format!("archive member at {off:#x} extends past end of file"))?;
            let body_end = body_off + body.len();
            let member = if name == "/" || name.is_empty() {
                if linker_member_seen == 0 {
                    parse_first_linker_member(body, &mut index)?;
                }
                linker_member_seen += 1;
                Member::Meta
            } else if name == "//" {
                long_names = body;
                Member::Meta
            } else if external {
                let path = if let Some(offset) = name.strip_prefix('/') {
                    let offset: usize = offset
                        .trim_end_matches('/')
                        .trim()
                        .parse()
                        .context("invalid thin archive name offset")?;
                    let entry = long_names
                        .get(offset..)
                        .context("thin archive name offset is out of bounds")?;
                    let end = entry
                        .windows(2)
                        .position(|w| w == b"/\n")
                        .or_else(|| entry.iter().position(|&b| b == 0))
                        .context("unterminated thin archive member name")?;
                    std::str::from_utf8(&entry[..end]).context("thin archive path is not UTF-8")?
                } else {
                    name.trim_end_matches('/')
                };
                if path.is_empty() {
                    bail!("empty thin archive member path");
                }
                Member::Thin(path)
            } else if !is_bigobj(body)
                && FixedRecord::<4>::at(body, 0).is_some_and(|prefix| {
                    prefix.u16_le::<0>() == 0 && prefix.u16_le::<2>() == 0xffff
                })
            {
                // Validate every member eagerly, but retain the borrowed
                // record and allocate its strings only if archive extraction
                // actually selects it.
                parse_short_import_ref(body)?;
                Member::Import(body)
            } else {
                Member::Coff(body)
            };
            members.push((off as u64, member));
            off = body_end
                .checked_add(stored_size & 1)
                .context("archive member alignment overflow")?;
            if off > data.len() {
                bail!("archive member at {body_off:#x} is missing its alignment byte");
            }
        }
        let member_offsets: rustc_hash::FxHashSet<u64> =
            members.iter().map(|(offset, _)| *offset).collect();
        if let Some((_, offset)) = index
            .iter()
            .find(|(_, offset)| !member_offsets.contains(offset))
        {
            bail!("archive symbol index names missing member at {offset:#x}");
        }
        Ok(Archive { members, index })
    }
}

fn parse_first_linker_member<'a>(body: &'a [u8], index: &mut Vec<(&'a [u8], u64)>) -> Result<()> {
    let header = FixedRecord::<4>::at(body, 0).context("archive linker member is too small")?;
    let n = header.u32_be::<0>() as usize;
    let offsets_start = 4usize;
    let Some(offsets) = FixedRecordTable::<4>::new(body, offsets_start, n) else {
        bail!("archive symbol index is truncated");
    };
    let names_start = offsets_start + offsets.bytes().len();
    let mut name_cur = names_start;
    index.reserve(n);
    for offset in offsets.iter() {
        if name_cur >= body.len() {
            bail!("archive symbol index has fewer than {n} names");
        }
        let moff = offset.u32_be::<0>() as u64;
        let end = memchr::memchr(0, &body[name_cur..])
            .map(|p| name_cur + p)
            .context("archive symbol-index name is not NUL-terminated")?;
        index.push((&body[name_cur..end], moff));
        name_cur = end + 1;
    }
    Ok(())
}

#[doc(hidden)]
pub fn is_bigobj(body: &[u8]) -> bool {
    body.starts_with(&[0, 0, 0xff, 0xff])
        && body.get(12..28)
            == Some(&[
                0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
                0xdc, 0xb8,
            ])
}

#[doc(hidden)]
pub fn parse_short_import(body: &[u8]) -> Result<ShortImport> {
    let import = parse_short_import_ref(body)?;
    Ok(ShortImport {
        machine: import.machine,
        dll: import.dll.to_string(),
        name: import.name.to_string(),
        import_name: import.import_name.to_string(),
        import_type: import.import_type,
        name_type: import.name_type,
        ordinal_or_hint: import.ordinal_or_hint,
    })
}

struct ShortImportRef<'a> {
    machine: u16,
    dll: &'a str,
    name: &'a str,
    import_name: &'a str,
    import_type: u16,
    name_type: u16,
    ordinal_or_hint: u16,
}

fn parse_short_import_ref(body: &[u8]) -> Result<ShortImportRef<'_>> {
    let header = FixedRecord::<20>::at(body, 0).context("short import member too small")?;
    let machine = header.u16_le::<6>();
    if !matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64) {
        return Err(bald_error::unsupported(format!(
            "unsupported short-import machine {machine:#06x}"
        )));
    }
    let size_of_data = header.u32_le::<12>() as usize;
    let version = header.u16_le::<4>();
    if version != 0 {
        return Err(bald_error::unsupported(format!(
            "unsupported short-import version {version}"
        )));
    }
    let ordinal_or_hint = header.u16_le::<16>();
    let type_field = header.u16_le::<18>();
    let rest = bald_binary_read::slice(body, 20, size_of_data)
        .context("short import member has truncated name data")?;
    if rest.last() != Some(&0) {
        bail!("short import member name data is not NUL-terminated");
    }
    let import_type = type_field & 0x3;
    let name_type = (type_field >> 2) & 0x7;
    if type_field & !0x1f != 0
        || import_type > IMPORT_TYPE_CONST
        || name_type > IMPORT_NAME_EXPORTAS
    {
        return Err(bald_error::unsupported(format!(
            "unsupported short-import type field {type_field:#06x}"
        )));
    }
    let mut it = rest.split(|&c| c == 0);
    let name_bytes = it.next().unwrap_or(&[]);
    let dll_bytes = it
        .next()
        .context("short import member has no NUL-terminated DLL name")?;
    if name_bytes.is_empty() || dll_bytes.is_empty() {
        bail!("short import member has an empty symbol or DLL name");
    }
    let name = std::str::from_utf8(name_bytes).context("short-import symbol name is not UTF-8")?;
    let dll = std::str::from_utf8(dll_bytes).context("short-import DLL name is not UTF-8")?;
    let stripped = name.strip_prefix(['?', '@', '_']).unwrap_or(name);
    let import_name = match name_type {
        IMPORT_NAME_ORDINAL => "",
        IMPORT_NAME_NAME => name,
        IMPORT_NAME_NOPREFIX => stripped,
        IMPORT_NAME_UNDECORATE => stripped.split('@').next().unwrap_or(""),
        IMPORT_NAME_EXPORTAS => {
            let export = it
                .next()
                .context("short IMPORT_NAME_EXPORTAS member has no export-name string")?;
            std::str::from_utf8(export).context("short-import export name is not UTF-8")?
        }
        _ => unreachable!(),
    };
    if name_type != IMPORT_NAME_ORDINAL && import_name.is_empty() {
        bail!("short import member has an empty derived import name");
    }
    Ok(ShortImportRef {
        machine,
        dll,
        name,
        import_name,
        import_type,
        name_type,
        ordinal_or_hint,
    })
}
