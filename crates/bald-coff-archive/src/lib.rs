//! Microsoft COFF archive and short-import reader.

use anyhow::{Context, Result, bail};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

pub const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";

pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(ARCHIVE_MAGIC)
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
    Import(ShortImport),
    Meta,
}

pub struct Archive<'a> {
    pub members: Vec<(u64, Member<'a>)>,
    pub index: Vec<(Vec<u8>, u64)>,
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
        while off < data.len() {
            let header_end = off
                .checked_add(60)
                .context("archive member-header offset overflow")?;
            if header_end > data.len() {
                bail!("truncated archive member header at {off:#x}");
            }
            let hdr = &data[off..off + 60];
            if &hdr[58..60] != b"`\n" {
                bail!("invalid archive member header at {off:#x}");
            }
            let name = std::str::from_utf8(&hdr[0..16])
                .context("archive member name is not ASCII")?
                .trim_end();
            let size_text = std::str::from_utf8(&hdr[48..58])
                .context("archive member size is not ASCII")?
                .trim()
                .to_string();
            let size: usize = size_text.parse().with_context(|| {
                format!("invalid archive member size `{size_text}` at {off:#x}")
            })?;
            let body_off = header_end;
            let body_end = body_off
                .checked_add(size)
                .context("archive member size overflow")?;
            let body = data
                .get(body_off..body_end)
                .with_context(|| format!("archive member at {off:#x} extends past end of file"))?;
            let member = if name == "/" || name.is_empty() {
                if linker_member_seen == 0 {
                    parse_first_linker_member(body, &mut index)?;
                }
                linker_member_seen += 1;
                Member::Meta
            } else if name == "//" {
                Member::Meta
            } else if body.len() >= 4
                && u16::from_le_bytes([body[0], body[1]]) == 0
                && u16::from_le_bytes([body[2], body[3]]) == 0xFFFF
            {
                Member::Import(parse_short_import(body)?)
            } else {
                Member::Coff(body)
            };
            members.push((off as u64, member));
            off = body_end
                .checked_add(size & 1)
                .context("archive member alignment overflow")?;
            if off > data.len() {
                bail!("archive member at {body_off:#x} is missing its alignment byte");
            }
        }
        let member_offsets: std::collections::HashSet<u64> =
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

fn parse_first_linker_member(body: &[u8], index: &mut Vec<(Vec<u8>, u64)>) -> Result<()> {
    if body.len() < 4 {
        bail!("archive linker member is too small");
    }
    let n = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let offsets_start = 4usize;
    let names_start = n
        .checked_mul(4)
        .and_then(|size| offsets_start.checked_add(size))
        .context("archive symbol-index size overflow")?;
    if names_start > body.len() {
        bail!("archive symbol index is truncated");
    }
    let mut name_cur = names_start;
    for i in 0..n {
        if name_cur >= body.len() {
            bail!("archive symbol index has fewer than {n} names");
        }
        let o = offsets_start + i * 4;
        let moff = u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as u64;
        let end = body[name_cur..]
            .iter()
            .position(|&c| c == 0)
            .map(|p| name_cur + p)
            .context("archive symbol-index name is not NUL-terminated")?;
        index.push((body[name_cur..end].to_vec(), moff));
        name_cur = end + 1;
    }
    Ok(())
}

#[doc(hidden)]
pub fn parse_short_import(body: &[u8]) -> Result<ShortImport> {
    if body.len() < 20 {
        bail!("short import member too small");
    }
    let machine = u16::from_le_bytes([body[6], body[7]]);
    if !matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64) {
        bail!("unsupported short-import machine {machine:#06x}");
    }
    let size_of_data = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
    let version = u16::from_le_bytes([body[4], body[5]]);
    if version != 0 {
        bail!("unsupported short-import version {version}");
    }
    let ordinal_or_hint = u16::from_le_bytes([body[16], body[17]]);
    let type_field = u16::from_le_bytes([body[18], body[19]]);
    let data_end = 20usize
        .checked_add(size_of_data)
        .context("short-import data size overflow")?;
    let rest = body
        .get(20..data_end)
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
        bail!("unsupported short-import type field {type_field:#06x}");
    }
    let mut it = rest.split(|&c| c == 0);
    let name_bytes = it.next().unwrap_or(&[]);
    let dll_bytes = it
        .next()
        .context("short import member has no NUL-terminated DLL name")?;
    if name_bytes.is_empty() || dll_bytes.is_empty() {
        bail!("short import member has an empty symbol or DLL name");
    }
    let name = std::str::from_utf8(name_bytes)
        .context("short-import symbol name is not UTF-8")?
        .to_string();
    let dll = std::str::from_utf8(dll_bytes)
        .context("short-import DLL name is not UTF-8")?
        .to_string();
    let stripped = name.strip_prefix(['?', '@', '_']).unwrap_or(name.as_str());
    let import_name = match name_type {
        IMPORT_NAME_ORDINAL => String::new(),
        IMPORT_NAME_NAME => name.clone(),
        IMPORT_NAME_NOPREFIX => stripped.to_string(),
        IMPORT_NAME_UNDECORATE => stripped.split('@').next().unwrap_or("").to_string(),
        IMPORT_NAME_EXPORTAS => {
            let export = it
                .next()
                .context("short IMPORT_NAME_EXPORTAS member has no export-name string")?;
            std::str::from_utf8(export)
                .context("short-import export name is not UTF-8")?
                .to_string()
        }
        _ => unreachable!(),
    };
    if name_type != IMPORT_NAME_ORDINAL && import_name.is_empty() {
        bail!("short import member has an empty derived import name");
    }
    Ok(ShortImport {
        machine,
        dll,
        name,
        import_name,
        import_type,
        name_type,
        ordinal_or_hint,
    })
}
