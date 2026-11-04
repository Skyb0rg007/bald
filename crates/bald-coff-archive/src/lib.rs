//! Microsoft COFF archive and short-import reader.

use anyhow::{Context, Result, bail};
use bald_ar::{ARCHIVE_MAGIC, THIN_MAGIC};
use bald_binary_read::FixedRecord;
use bald_error::implementation::integer_context as int_context;
use bstr::{BStr, BString, ByteSlice};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;
const IMAGE_FILE_MACHINE_ARM64EC: u16 = 0xA641;
const IMAGE_FILE_MACHINE_ARM64X: u16 = 0xA64E;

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
    pub dll: BString,
    pub name: BString,
    pub import_name: BString,
    pub import_type: u16,
    pub name_type: u8,
    /// The provider was a directly linked DLL, rather than an import archive.
    pub direct_dll: bool,
    pub ordinal_or_hint: u16,
    /// The import library that provided it, as the link named it; empty
    /// until extraction selects the member.
    pub library: String,
    /// Where the link found it: the library's input index and the member's
    /// offset. lld-link meets import members in this order.
    pub member: (usize, u64),
}

impl ShortImport {
    /// Stable cache/GUID identity, including the provider's ordering policy.
    /// Ordinary import records retain their original two-byte encoding.
    pub fn identity_name_type(&self) -> u16 {
        u16::from(self.name_type) | (u16::from(self.direct_dll) << 8)
    }
}

pub enum Member<'a> {
    Coff(&'a [u8]),
    Thin(&'a std::path::Path),
    Import(&'a [u8]),
    Meta,
}

pub struct Archive<'a> {
    pub members: Vec<(u64, Member<'a>)>,
    /// Each member's stored name, long names resolved, the GNU `/`
    /// terminator removed, and made stable as `bald_input_name` does input
    /// paths (rustc's per-invocation object names). Empty for linker and
    /// long-name members, and for names more than one member shares.
    pub names: Vec<std::borrow::Cow<'a, str>>,
    pub index: Vec<(&'a [u8], u64)>,
    /// Whether a COFF second linker member follows the first. lld-link (and
    /// link.exe) then walk the symbol table in its name-sorted order; `index`
    /// keeps the first member's order.
    pub sorted_index: bool,
}

impl<'a> Archive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Archive<'a>> {
        if !is_archive(data) {
            bail!("not an archive");
        }
        let mut members = Vec::new();
        let mut names = Vec::new();
        let mut index = Vec::new();
        let mut off = ARCHIVE_MAGIC.len();
        let mut linker_member_seen = false;
        let mut sorted_index = false;
        let thin = data.starts_with(THIN_MAGIC);
        let mut long_names = &[][..];
        while off < data.len() {
            let header = bald_ar::Header::at(data, off).map_err(|error| match error {
                bald_ar::HeaderError::Truncated => {
                    anyhow::anyhow!("truncated archive member header at {off:#x}")
                }
                bald_ar::HeaderError::InvalidTrailer => {
                    anyhow::anyhow!("invalid archive member header at {off:#x}")
                }
            })?;
            let name_bytes = header.name_field().trim_ascii_end();
            let name = std::str::from_utf8(name_bytes).unwrap_or("<native-name>");
            let size_text =
                std::str::from_utf8(header.size_field()).context("archive member size is not ASCII")?.trim();
            let size: usize =
                size_text.parse().with_context(|| format!("invalid archive member size `{size_text}` at {off:#x}"))?;
            let body_off = header.body_start();
            let external = thin && !matches!(name, "/" | "//" | "/SYM64/" | "");
            let stored_size = if external { 0 } else { size };
            let body = bald_ar::member_body(data, body_off, stored_size)
                .with_context(|| format!("archive member at {off:#x} extends past end of file"))?;
            let (name, name_bytes, body) = if name.starts_with("#1/") && !thin {
                let member =
                    header.regular_member(data, &mut long_names).context("invalid BSD archive inline member name")?;
                let bytes = member.name.unwrap_or_default();
                let name = std::str::from_utf8(bytes).unwrap_or("<native-name>");
                (name, bytes, member.data)
            } else {
                (name, name_bytes, body)
            };
            let member = if matches!(name, "__.SYMDEF" | "__.SYMDEF SORTED" | "__.SYMDEF_64" | "__.SYMDEF_64 SORTED") {
                if !linker_member_seen {
                    parse_bsd_linker_member(body, &mut index, name.contains("_64"))?;
                }
                linker_member_seen = true;
                Member::Meta
            } else if matches!(name, "/" | "/SYM64/" | "") {
                sorted_index |= linker_member_seen && name == "/";
                if !linker_member_seen {
                    parse_first_linker_member(body, &mut index, name == "/SYM64/")?;
                }
                linker_member_seen = true;
                Member::Meta
            } else if name == "//" {
                long_names = body;
                Member::Meta
            } else if name == "/<ECSYMBOLS>/" {
                // An ARM64X library's index of its ARM64EC symbols. Bald
                // links no ARM64EC image, so it reads only the native index,
                // as lld-link does for an ARM64 image.
                Member::Meta
            } else if external {
                let path = if let Some(offset) = name.strip_prefix('/') {
                    let offset: usize =
                        offset.trim_end_matches('/').trim().parse().context("invalid thin archive name offset")?;
                    let entry = long_names.get(offset..).context("thin archive name offset is out of bounds")?;
                    let end = bald_ar::long_name_end(entry, 0).context("unterminated thin archive member name")?;
                    &entry[..end]
                } else {
                    let field = header.name_field().trim_ascii_end();
                    field.strip_suffix(b"/").unwrap_or(field)
                };
                if path.is_empty() {
                    bail!("empty thin archive member path");
                }
                Member::Thin(thin_path(path)?)
            } else if !is_bigobj(body)
                && FixedRecord::<4>::at(body, 0)
                    .is_some_and(|prefix| prefix.u16_le::<0>() == 0 && prefix.u16_le::<2>() == 0xffff)
            {
                if matches!(
                    FixedRecord::<8>::at(body, 0).map(|header| header.u16_le::<6>()),
                    Some(IMAGE_FILE_MACHINE_ARM64EC | IMAGE_FILE_MACHINE_ARM64X)
                ) {
                    // An ARM64X library's ARM64EC import, which only the
                    // ARM64EC index names.
                    Member::Meta
                } else if FixedRecord::<6>::at(body, 0).is_some_and(|h| h.u16_le::<4>() != 0) {
                    // An anonymous object, not an import (version 0): MSVC's
                    // /GL objects. As in lld-link, it is refused only if
                    // extraction selects it, not for being in the library.
                    Member::Coff(body)
                } else {
                    // Validate every member eagerly, but retain the borrowed
                    // record and allocate its strings only if archive
                    // extraction actually selects it.
                    parse_short_import_ref(body)?;
                    Member::Import(body)
                }
            } else {
                Member::Coff(body)
            };
            names.push(match member {
                Member::Meta => "".into(),
                Member::Thin(path) => path_identity(path),
                Member::Coff(_) | Member::Import(_) => stable_name(
                    member_name(name_bytes, long_names).context("invalid or unterminated archive member name")?,
                ),
            });
            members.push((off as u64, member));
            off = bald_ar::next_member(body_off, stored_size).context("archive member alignment overflow")?;
            // The final odd-sized member may end at EOF without a pad.
            if body_off + stored_size == data.len() {
                break;
            }
        }
        let mut member_offsets = rustc_hash::FxHashSet::with_capacity_and_hasher(members.len(), Default::default());
        member_offsets
            .extend(members.iter().filter(|(_, member)| !matches!(member, Member::Meta)).map(|(offset, _)| *offset));
        if let Some((_, offset)) = index.iter().find(|(_, offset)| !member_offsets.contains(offset)) {
            bail!("archive symbol index names missing member at {offset:#x}");
        }
        let mut seen = rustc_hash::FxHashMap::default();
        let mut shared = Vec::new();
        for (at, name) in names.iter().enumerate() {
            if let Some(first) = seen.insert(name.clone(), at) {
                shared.extend([first, at]);
            }
        }
        for at in shared {
            names[at] = "".into();
        }
        Ok(Archive { members, names, index, sorted_index })
    }
}

/// Borrow native member paths without an allocation or Unicode normalization.
#[inline]
pub fn thin_path(bytes: &[u8]) -> Result<&std::path::Path> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(std::path::Path::new(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        Ok(std::path::Path::new(std::str::from_utf8(bytes).context("thin archive path is not UTF-8 on this host")?))
    }
}

/// String-only retained object labels must never alias lossy Unicode paths.
/// The NUL tag cannot occur in a filesystem path and forces unsupported
/// native manifest reopening to fall back rather than open a different file.
#[inline]
pub fn path_identity(path: &std::path::Path) -> std::borrow::Cow<'_, str> {
    bald_input_file_name::of_path(path)
}

fn stable_name(name: &[u8]) -> std::borrow::Cow<'_, str> {
    match bald_input_file_name::encode(name) {
        std::borrow::Cow::Borrowed(text) => bald_input_name::stable_input_name(text),
        std::borrow::Cow::Owned(text) => bald_input_name::stable_input_name(&text).into_owned().into(),
    }
}

/// The original member spelling for compiler identities, including duplicate names.
/// Normal archive indexing uses stable names instead; this is only needed by
/// distributed ThinLTO. Resolve a long-name table from the metadata prefix.
pub fn stored_member_name(data: &[u8], offset: u64) -> Result<&[u8]> {
    let offset = usize::try_from(offset)?;
    let header = bald_ar::Header::at(data, offset).ok().context("invalid archive member header")?;
    let field = header.name_field().trim_ascii_end();
    let mut long_names = &[][..];
    if field.starts_with(b"/") {
        let mut at = ARCHIVE_MAGIC.len();
        while at < offset {
            let prefix = bald_ar::Header::at(data, at).ok().context("invalid archive metadata header")?;
            let member = prefix.regular_member(data, &mut long_names).context("invalid archive metadata")?;
            if !long_names.is_empty() {
                break;
            }
            at = member.next;
        }
    }
    if field.starts_with(b"#1/") {
        return header
            .regular_member(data, &mut long_names)
            .and_then(|member| member.name)
            .context("invalid BSD archive member name");
    }
    member_name(field, long_names).context("invalid archive member name")
}

/// A header's inline bytes or its entry in the GNU long-name table.
fn member_name<'a>(field: &'a [u8], long_names: &'a [u8]) -> Option<&'a [u8]> {
    let Some(offset) = field.strip_prefix(b"/") else {
        return Some(field.strip_suffix(b"/").unwrap_or(field));
    };
    let offset = std::str::from_utf8(offset).ok()?.trim().parse::<usize>().ok()?;
    let entry = long_names.get(offset..)?;
    let end = bald_ar::long_name_end(entry, 0)?;
    Some(&entry[..end])
}

fn parse_first_linker_member<'a>(body: &'a [u8], index: &mut Vec<(&'a [u8], u64)>, wide: bool) -> Result<()> {
    let word = |at| {
        if wide {
            bald_binary_read::read_u64_be(body, at)
        } else {
            bald_binary_read::read_u32_be(body, at).map(u64::from)
        }
    };
    let width = if wide { 8 } else { 4 };
    let count = usize::try_from(word(0).context("archive linker member is too small")?)
        .map_err(|e| int_context(e, "archive symbol count exceeds memory"))?;
    let names_start =
        bald_binary_read::array_end(body, width, count, width).context("archive symbol index is truncated")?;
    let mut name_cur = names_start;
    index.reserve(count);
    for i in 0..count {
        let offset = word(width + i * width).unwrap();
        let rest = body.get(name_cur..).context("archive symbol index has fewer names than offsets")?;
        let length = memchr::memchr(0, rest).context("archive symbol-index name is not NUL-terminated")?;
        if length == 0 {
            bail!("archive symbol index has an empty symbol name");
        }
        index.push((&rest[..length], offset));
        name_cur += length + 1;
    }
    Ok(())
}

/// BSD ranlib tables use byte lengths and (string offset, member offset)
/// pairs, unlike Microsoft's big-endian count followed by member offsets.
fn parse_bsd_linker_member<'a>(body: &'a [u8], index: &mut Vec<(&'a [u8], u64)>, wide: bool) -> Result<()> {
    let width = if wide { 8 } else { 4 };
    let word = |at, big| -> Option<u64> {
        match (wide, big) {
            (true, true) => bald_binary_read::read_u64_be(body, at),
            (true, false) => bald_binary_read::read_u64_le(body, at),
            (false, true) => bald_binary_read::read_u32_be(body, at).map(u64::from),
            (false, false) => bald_binary_read::read_u32_le(body, at).map(u64::from),
        }
    };
    // Either endian is used by BSD archives; only one normally fits the file.
    let layout = |big| -> Option<(usize, &'a [u8])> {
        let size = usize::try_from(word(0, big)?).ok()?;
        if !size.is_multiple_of(2 * width) {
            return None;
        }
        let end = bald_binary_read::range_end(body, width, size)?;
        let strings_size = usize::try_from(word(end, big)?).ok()?;
        let strings = bald_binary_read::slice(body, end.checked_add(width)?, strings_size)?;
        Some((size / (2 * width), strings))
    };
    let (big, (count, strings)) = layout(false)
        .map(|layout| (false, layout))
        .or_else(|| layout(true).map(|layout| (true, layout)))
        .context("invalid BSD archive symbol-index layout")?;
    index.reserve(count);
    for i in 0..count {
        let at = width + i * 2 * width;
        let string = usize::try_from(word(at, big).unwrap())
            .map_err(|e| int_context(e, "BSD archive string offset exceeds usize"))?;
        let name = strings.get(string..).context("BSD archive symbol name is out of bounds")?;
        let end = memchr::memchr(0, name).context("unterminated BSD archive symbol name")?;
        if end == 0 {
            bail!("empty BSD archive symbol name");
        }
        index.push((&name[..end], word(at + width, big).unwrap()));
    }
    Ok(())
}

#[doc(hidden)]
pub fn is_bigobj(body: &[u8]) -> bool {
    body.starts_with(&[0, 0, 0xff, 0xff])
        && body.get(12..28)
            == Some(&[0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8])
}

#[doc(hidden)]
pub fn parse_short_import(body: &[u8]) -> Result<ShortImport> {
    let import = parse_short_import_ref(body)?;
    Ok(ShortImport {
        machine: import.machine,
        dll: import.dll.to_owned(),
        name: import.name.to_owned(),
        import_name: import.import_name.to_owned(),
        import_type: import.import_type,
        name_type: import.name_type as u8,
        direct_dll: false,
        ordinal_or_hint: import.ordinal_or_hint,
        library: String::new(),
        member: (0, 0),
    })
}

struct ShortImportRef<'a> {
    machine: u16,
    dll: &'a BStr,
    name: &'a BStr,
    import_name: &'a BStr,
    import_type: u16,
    name_type: u16,
    ordinal_or_hint: u16,
}

fn parse_short_import_ref(body: &[u8]) -> Result<ShortImportRef<'_>> {
    let header = FixedRecord::<20>::at(body, 0).context("short import member too small")?;
    if header.u16_le::<0>() != 0 || header.u16_le::<2>() != 0xffff {
        bail!("invalid short-import signature");
    }
    let machine = header.u16_le::<6>();
    if !matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_I386) {
        return Err(bald_error::unsupported(format!("unsupported short-import machine {machine:#06x}")));
    }
    let size_of_data = header.u32_le::<12>() as usize;
    let version = header.u16_le::<4>();
    if version != 0 {
        return Err(bald_error::unsupported(format!("unsupported short-import version {version}")));
    }
    let ordinal_or_hint = header.u16_le::<16>();
    let type_field = header.u16_le::<18>();
    let rest =
        bald_binary_read::slice(body, 20, size_of_data).context("short import member has truncated name data")?;
    if rest.last() != Some(&0) {
        bail!("short import member name data is not NUL-terminated");
    }
    let import_type = type_field & 0x3;
    let name_type = (type_field >> 2) & 0x7;
    if type_field & !0x1f != 0 || import_type > IMPORT_TYPE_CONST || name_type > IMPORT_NAME_EXPORTAS {
        return Err(bald_error::unsupported(format!("unsupported short-import type field {type_field:#06x}")));
    }
    let mut it = rest.split(|&c| c == 0);
    let name_bytes = it.next().unwrap_or(&[]);
    let dll_bytes = it.next().context("short import member has no NUL-terminated DLL name")?;
    if name_bytes.is_empty() || dll_bytes.is_empty() {
        bail!("short import member has an empty symbol or DLL name");
    }
    let name = name_bytes.as_bstr();
    let dll = dll_bytes.as_bstr();
    let stripped =
        if name.first().is_some_and(|b| matches!(b, b'?' | b'@' | b'_')) { name[1..].as_bstr() } else { name };
    let import_name = match name_type {
        IMPORT_NAME_ORDINAL => b"".as_bstr(),
        IMPORT_NAME_NAME => name,
        IMPORT_NAME_NOPREFIX => stripped,
        IMPORT_NAME_UNDECORATE => stripped.split(|&b| b == b'@').next().unwrap_or_default().as_bstr(),
        IMPORT_NAME_EXPORTAS => {
            let export = it.next().context("short IMPORT_NAME_EXPORTAS member has no export-name string")?;
            export.as_bstr()
        }
        _ => unreachable!(),
    };
    if name_type != IMPORT_NAME_ORDINAL && import_name.is_empty() {
        bail!("short import member has an empty derived import name");
    }
    Ok(ShortImportRef { machine, dll, name, import_name, import_type, name_type, ordinal_or_hint })
}
