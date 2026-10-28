//! Mach-O debug-map source and object path support.
pub mod address;

use bald_macho_input::MachoObject;
use std::path::{Path, PathBuf};

/// Resolves the absolute paths a debug map's `N_OSO` entries should name.
///
/// A debug-map consumer resolves this path in its own process. Emitting the
/// relative command-line spelling therefore makes `dsymutil` lose the object
/// as soon as it runs from another directory. Absolute inputs need no process
/// context; relative inputs resolve the current directory once through
/// this resolver and propagate a failed lookup rather than writing a broken
/// map.
pub struct OsoPathResolver {
    cwd: Option<PathBuf>,
    zero_dates: bool,
}
impl Default for OsoPathResolver {
    fn default() -> Self {
        Self {
            cwd: None,
            zero_dates: bald_env::macho_zero_ar_date(),
        }
    }
}

impl OsoPathResolver {
    /// The source object's mtime, or the archive member's ar_date.
    pub fn timestamp(&self, name: &str) -> std::io::Result<u64> {
        if self.zero_dates {
            return Ok(0);
        }
        if let Some((archive, member)) = name.rsplit_once('(')
            && let Some(member) = member.strip_suffix(')')
        {
            let bytes = std::fs::read(bald_input_file_name::path(archive))?;
            let mut offset = 8;
            let mut names = &[][..];
            while let Ok(header) = bald_ar::Header::at(&bytes, offset) {
                let Some(found) = header.regular_member(&bytes, &mut names) else {
                    break;
                };
                if found.name == Some(bald_input_file_name::restore(member.as_bytes()).as_ref()) {
                    return Ok(std::str::from_utf8(&bytes[offset + 16..offset + 28])
                        .ok()
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or(0));
                }
                offset = found.next;
            }
            return Err(std::io::Error::other("debug-map archive member is missing"));
        }
        let metadata = match std::fs::metadata(bald_input_file_name::path(name)) {
            Ok(metadata) => metadata,
            // In-memory LTO objects have no filesystem timestamp.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        Ok(metadata
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs())
    }

    pub fn resolve(&mut self, name: &str) -> std::io::Result<Vec<u8>> {
        self.resolve_with(name, std::env::current_dir)
    }

    fn resolve_with(
        &mut self,
        name: &str,
        resolve_cwd: impl FnOnce() -> std::io::Result<PathBuf>,
    ) -> std::io::Result<Vec<u8>> {
        // An archive member is spelled `libfoo.a(bar.o)`; only the part before
        // the parenthesis is a path.
        let (path, member) = match name.find('(') {
            Some(i) if name.ends_with(')') => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        let path = bald_input_file_name::path(path);
        if path.is_absolute() {
            return Ok(oso_name(&path, member));
        }
        if let Some(cwd) = self.cwd.as_deref() {
            return Ok(oso_name(&cwd.join(path.as_ref()), member));
        }
        let cwd = resolve_cwd()?;
        let resolved = oso_name(&cwd.join(path.as_ref()), member);
        self.cwd = Some(cwd);
        Ok(resolved)
    }
}

/// Apply ld64's byte prefix to an absolute N_OSO name, for cold and retained links.
pub fn strip_oso_prefix(path: &mut Vec<u8>, prefix: Option<&str>) {
    if let Some(prefix) = prefix {
        let prefix = bald_input_file_name::decode(prefix);
        if path.starts_with(&prefix) {
            path.drain(..prefix.len());
        }
    }
}

fn oso_name(path: &Path, member: &str) -> Vec<u8> {
    let mut bytes = path.as_os_str().as_encoded_bytes().to_vec();
    bytes.extend_from_slice(&bald_input_file_name::restore(member.as_bytes()));
    bytes
}

/// The source path a debug-info object was compiled from.
///
/// Needed for the DEBUG MAP: ld64 does not copy DWARF into the linked image,
/// it emits stabs naming each object file (N_OSO) and the source it came from
/// (N_SO), and the debugger reads the DWARF out of the objects on demand.
/// Nothing else in the object carries that path — clang emits no stabs — so
/// it has to come from the compile unit's `DW_AT_name`.
///
/// Only the first DIE of a source-bearing unit is read, which is the one
/// attribute this needs; anything unrecognised makes it give up rather than
/// guess, and the caller falls back to the object's own path.
pub fn dwarf_source_path(obj: &MachoObject) -> Option<String> {
    let sect = |name: &str| -> Option<&[u8]> {
        obj.sections
            .iter()
            .find(|s| s.sectname == name && s.segname == "__DWARF")
            .map(|s| obj.section_bytes(s))
    };
    source_path(sect)
}

fn source_path<'a>(sect: impl Fn(&str) -> Option<&'a [u8]>) -> Option<String> {
    let info = sect("__debug_info")?;

    let mut units = Cur::new(info);
    while !units.bytes.remaining().is_empty() {
        let initial = units.u32()?;
        let wide = initial == u32::MAX;
        let size = if wide {
            units.u64()?
        } else {
            u64::from(initial)
        };
        if !wide && initial >= 0xffff_fff0 {
            return None;
        }
        let size = usize::try_from(size).ok()?;
        let body = units.bytes.remaining().get(..size)?;
        units.skip(size)?;
        let source = if wide {
            unit_source_path::<true>(&sect, body)
        } else {
            unit_source_path::<false>(&sect, body)
        };
        if source.is_some() {
            return source;
        }
    }
    None
}

fn unit_source_path<'a, const WIDE: bool>(
    sect: &impl Fn(&str) -> Option<&'a [u8]>,
    body: &[u8],
) -> Option<String> {
    let abbrev = sect("__debug_abbrev")?;
    // Unit-local bounds prevent a truncated header from borrowing the next unit.
    let mut p = Cur::new(body);
    let version = p.u16()?;
    if !(2..=5).contains(&version) {
        return None;
    }
    let offset_size = if WIDE { 8 } else { 4 };
    let (abbrev_off, addr_size) = if version == 5 {
        let unit_type = p.u8()?;
        let addr_size = p.u8()?;
        let off = p.offset(WIDE)?;
        p.skip(match unit_type {
            1 | 3 => 0,
            4 | 5 => 8,
            // A type DIE names a type, not a source file. Continue to the
            // next compilation unit rather than claiming its name as N_SO.
            2 | 6 => return None,
            _ => return None,
        })?;
        (off, addr_size)
    } else {
        let off = p.offset(WIDE)?;
        (off, p.u8()?)
    };
    if !matches!(addr_size, 4 | 8) {
        return None;
    }

    // --- the abbreviation this DIE uses ---
    let code = p.uleb()?;
    let mut a = Cur::new(abbrev.get(usize::try_from(abbrev_off).ok()?..)?);
    loop {
        let c = a.uleb()?;
        if c == 0 {
            return None; // end of table without finding it
        }
        let _tag = a.uleb()?;
        let _has_children = a.u8()?;
        if c == code {
            break;
        }
        loop {
            let at = a.uleb()?;
            let form = a.uleb()?;
            if form == 0x21 {
                a.uleb()?; // DW_FORM_implicit_const carries its value here
            }
            if at == 0 && form == 0 {
                break;
            }
        }
    }

    // Indexed strings are resolved after the attributes: their base can
    // follow DW_AT_name, and later units can own a different contribution.
    // --- walk this DIE's attributes, collecting the name and the directory --
    //
    // Both, not just the name: DWARF records a compile unit's name exactly as
    // the compiler was given it, so `clang -c d1.c` yields the bare "d1.c".
    // ld64 emits the directory as its own N_SO ahead of the base name, and a
    // debugger has nothing to resolve a relative path against otherwise.
    const DW_AT_NAME: u64 = 0x03;
    const DW_AT_COMP_DIR: u64 = 0x1b;
    let mut name: Option<&str> = None;
    let mut comp_dir: Option<&str> = None;
    let mut name_index = None;
    let mut dir_index = None;
    let mut string_base = None;
    loop {
        let at = a.uleb()?;
        let form = a.uleb()?;
        let implicit = if form == 0x21 { Some(a.sleb()?) } else { None };
        if at == 0 && form == 0 {
            break;
        }
        if at == 0x72 {
            // DW_AT_str_offsets_base
            string_base = Some(p.offset(WIDE)?);
            if (name.is_some() || name_index.is_some())
                && (comp_dir.is_some() || dir_index.is_some())
                && (string_base.is_some() || (name_index.is_none() && dir_index.is_none()))
            {
                break;
            }
            continue;
        }
        if at == DW_AT_NAME || at == DW_AT_COMP_DIR {
            let index = match form {
                0x1a => Some(p.uleb()?),
                0x25 => Some(u64::from(p.u8()?)),
                0x26 => Some(u64::from(p.u16()?)),
                0x27 => Some(u64::from(u32::from_le_bytes([
                    p.u8()?,
                    p.u8()?,
                    p.u8()?,
                    0,
                ]))),
                0x28 => Some(u64::from(p.u32()?)),
                _ => None,
            };
            if let Some(index) = index {
                if at == DW_AT_NAME {
                    name_index = Some(index);
                } else {
                    dir_index = Some(index);
                }
                if (name.is_some() || name_index.is_some())
                    && (comp_dir.is_some() || dir_index.is_some())
                    && (string_base.is_some() || (name_index.is_none() && dir_index.is_none()))
                {
                    break;
                }
                continue;
            }
            let value = match form {
                0x08 => p.cstr(), // DW_FORM_string, inline
                0x0e => {
                    // DW_FORM_strp: offset into __debug_str
                    let off = usize::try_from(p.offset(WIDE)?).ok()?;
                    cstr_at(sect("__debug_str")?, off)
                }
                0x1f => {
                    // DW_FORM_line_strp: offset into __debug_line_str
                    let off = usize::try_from(p.offset(WIDE)?).ok()?;
                    cstr_at(sect("__debug_line_str")?, off)
                }
                // DW_FORM_implicit_const occupies no bytes in the DIE.
                _ if implicit.is_some() => None,
                // Any other form: step over it, so a later attribute still
                // reads from its own offset.
                _ => {
                    skip_form(&mut p, form, offset_size, addr_size, version)?;
                    None
                }
            };
            if at == DW_AT_NAME {
                name = value;
            } else {
                comp_dir = value;
            }
            if (name.is_some() || name_index.is_some())
                && (comp_dir.is_some() || dir_index.is_some())
                && (string_base.is_some() || (name_index.is_none() && dir_index.is_none()))
            {
                break;
            }
            continue;
        }
        // Not it: step over the value.
        if implicit.is_some() {
            continue; // DW_FORM_implicit_const occupies no bytes in the DIE
        }
        skip_form(&mut p, form, offset_size, addr_size, version)?;
    }
    let table = if name_index.is_some() || dir_index.is_some() {
        Some((
            indexed_table(sect("__debug_str_offs")?, string_base)?,
            sect("__debug_str")?,
        ))
    } else {
        None
    };
    let strx = |index| {
        let (table, strings) = table?;
        indexed_string(table, strings, index)
    };
    let name = name.or_else(|| strx(name_index?))?;
    let comp_dir = comp_dir.or_else(|| strx(dir_index?));
    Some(match comp_dir {
        Some(dir) if !name.starts_with('/') && !dir.is_empty() => {
            let dir = dir.trim_end_matches('/');
            let mut path = String::with_capacity(dir.len() + 1 + name.len());
            path.push_str(dir);
            path.push('/');
            path.push_str(name);
            path
        }
        _ => name.to_string(),
    })
}

fn indexed_table(offs: &[u8], base: Option<u64>) -> Option<(&[u8], bool)> {
    let mut position = 0usize;
    while position < offs.len() {
        let mut header = Cur::new(offs.get(position..)?);
        let initial = header.u32()?;
        let wide = initial == u32::MAX;
        let length = if wide {
            header.u64()?
        } else {
            u64::from(initial)
        };
        let start = position.checked_add(if wide { 12 } else { 4 })?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        let mut table = Cur::new(offs.get(start..end)?);
        if table.u16()? != 5 || table.u16()? != 0 {
            return None;
        }
        let entries = start.checked_add(4)?;
        let requested = base
            .map(usize::try_from)
            .transpose()
            .ok()?
            .unwrap_or(entries);
        if entries <= requested && requested <= end {
            return Some((offs.get(requested..end)?, wide));
        }
        position = end;
    }
    None
}

fn indexed_string<'a>(
    (entries, wide): (&[u8], bool),
    strings: &'a [u8],
    index: u64,
) -> Option<&'a str> {
    let width = if wide { 8 } else { 4 };
    let at = usize::try_from(index).ok()?.checked_mul(width)?;
    let mut value = Cur::new(entries.get(at..)?);
    cstr_at(strings, usize::try_from(value.offset(wide)?).ok()?)
}

fn cstr_at(sec: &[u8], off: usize) -> Option<&str> {
    let rest = sec.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}

/// Advance past one attribute value. Returns None for any form whose size
/// cannot be determined, which aborts the whole read rather than desynchronise.
fn skip_form(
    p: &mut Cur,
    form: u64,
    offset_size: usize,
    addr_size: u8,
    version: u16,
) -> Option<()> {
    let n = match form {
        0x01 => usize::from(addr_size), // addr (64-bit targets only, as here)
        0x0b => 1,                      // data1
        0x05 => 2,                      // data2
        0x06 => 4,                      // data4
        0x07 => 8,                      // data8
        0x1e => 16,                     // data16
        0x08 => return p.cstr().map(|_| ()), // string
        0x09 => p.uleb()? as usize,     // block
        0x0a => p.u8()? as usize,       // block1
        0x03 => p.u16()? as usize,      // block2: a u16 length, then the bytes
        0x04 => p.u32()? as usize,      // block4: a u32 length, then the bytes
        0x0c => 1,                      // flag
        0x19 => 0,                      // flag_present
        0x0d => return p.sleb().map(|_| ()), // sdata
        0x0f => return p.uleb().map(|_| ()), // udata
        0x0e | 0x17 | 0x1f => offset_size,
        0x10 => {
            if version == 2 {
                usize::from(addr_size)
            } else {
                offset_size
            }
        } // strp, sec_offset, line_strp, ref_addr(32-bit)
        0x11 => 1,                           // ref1
        0x12 => 2,                           // ref2
        0x13 => 4,                           // ref4
        0x14 => 8,                           // ref8
        0x15 => return p.uleb().map(|_| ()), // ref_udata
        0x16 => {
            // indirect: the form itself is in the data
            let f = p.uleb()?;
            return skip_form(p, f, offset_size, addr_size, version);
        }
        0x18 => p.uleb()? as usize,          // exprloc
        0x1a => return p.uleb().map(|_| ()), // strx
        0x25 => 1,                           // strx1
        0x1b => return p.uleb().map(|_| ()), // addrx
        0x20 => 8,                           // ref_sig8
        0x22 => return p.uleb().map(|_| ()), // loclistx
        0x23 => return p.uleb().map(|_| ()), // rnglistx
        0x26 => 2,                           // strx2
        0x27 => 3,                           // strx3
        0x28 => 4,                           // strx4
        0x29 => 1,                           // addrx1
        0x2a => 2,                           // addrx2
        0x2b => 3,                           // addrx3
        0x2c => 4,                           // addrx4
        _ => return None,
    };
    p.skip(n)
}

/// A bounds-checked cursor. Every read returns None past the end rather than
/// panicking: this is parsing attacker-shaped input in the general case.
struct Cur<'a> {
    bytes: bald_binary_read::Cursor<'a>,
}

impl<'a> Cur<'a> {
    fn new(d: &'a [u8]) -> Self {
        Cur {
            bytes: bald_binary_read::Cursor::new(d),
        }
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes.skip(n)
    }
    fn u8(&mut self) -> Option<u8> {
        self.bytes.read_u8()
    }
    fn u16(&mut self) -> Option<u16> {
        self.bytes.read_u16_le()
    }
    fn u32(&mut self) -> Option<u32> {
        self.bytes.read_u32_le()
    }
    fn u64(&mut self) -> Option<u64> {
        self.bytes.read_u64_le()
    }
    fn offset(&mut self, wide: bool) -> Option<u64> {
        if wide {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }
    fn uleb(&mut self) -> Option<u64> {
        self.bytes.read_uleb128().ok()
    }
    fn sleb(&mut self) -> Option<i64> {
        self.bytes.read_sleb128().ok()
    }
    fn cstr(&mut self) -> Option<&'a str> {
        let rest = self.bytes.remaining();
        let end = rest.iter().position(|&b| b == 0)?;
        self.bytes.skip(end + 1)?;
        std::str::from_utf8(&rest[..end]).ok()
    }
}

#[cfg(test)]
mod leb_tests {
    use super::Cur;

    #[test]
    fn rejects_leb128_payload_overflow() {
        let mut unsigned = [0x80; 10];
        unsigned[9] = 0x02;
        assert_eq!(Cur::new(&unsigned).uleb(), None);
        let mut signed = [0x80; 10];
        signed[9] = 0x01;
        assert_eq!(Cur::new(&signed).sleb(), None);
    }

    #[test]
    fn sized_blocks_skip_their_contents() {
        // block2: length 3, three bytes, then the next value.
        let block2 = [3, 0, 0xaa, 0xbb, 0xcc, 0x42];
        let mut p = Cur::new(&block2);
        super::skip_form(&mut p, 0x03, 4, 8, 4).unwrap();
        assert_eq!(p.u8(), Some(0x42));
        let block4 = [2, 0, 0, 0, 0xaa, 0xbb, 0x42];
        let mut p = Cur::new(&block4);
        super::skip_form(&mut p, 0x04, 4, 8, 4).unwrap();
        assert_eq!(p.u8(), Some(0x42));
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn relative_oso_paths_share_one_resolved_working_directory() {
        let mut resolver = OsoPathResolver::default();
        let build = PathBuf::from("build-root");
        let first = resolver
            .resolve_with("one.o", || Ok(build.clone()))
            .unwrap();
        let second = resolver
            .resolve_with("lib.a(two.o)", || {
                panic!("cached working directory should be reused")
            })
            .unwrap();
        assert_eq!(first, build.join("one.o").as_os_str().as_encoded_bytes());
        assert_eq!(
            second,
            format!("{}(two.o)", build.join("lib.a").display()).as_bytes()
        );
    }

    #[test]
    fn absolute_oso_paths_need_no_working_directory() {
        let mut resolver = OsoPathResolver::default();
        let archive = std::env::current_dir().unwrap().join("objects/lib.a");
        let name = format!("{}(member.o)", archive.display());
        let path = resolver
            .resolve_with(&name, || {
                panic!("absolute object path must not query the working directory")
            })
            .unwrap();
        assert_eq!(path, name.as_bytes());
        assert!(resolver.cwd.is_none());
    }

    #[test]
    fn relative_oso_path_preserves_a_working_directory_failure() {
        let mut resolver = OsoPathResolver::default();
        let error = resolver
            .resolve_with("object.o", || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "working directory was removed",
                ))
            })
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(resolver.cwd.is_none());
    }
}

#[cfg(test)]
mod unit_headers;
