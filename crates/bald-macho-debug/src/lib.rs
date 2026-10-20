//! Mach-O debug-map source and object path support.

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
#[derive(Default)]
pub struct OsoPathResolver {
    cwd: Option<PathBuf>,
}

impl OsoPathResolver {
    pub fn resolve(&mut self, name: &str) -> std::io::Result<String> {
        self.resolve_with(name, std::env::current_dir)
    }

    fn resolve_with(
        &mut self,
        name: &str,
        resolve_cwd: impl FnOnce() -> std::io::Result<PathBuf>,
    ) -> std::io::Result<String> {
        // An archive member is spelled `libfoo.a(bar.o)`; only the part before
        // the parenthesis is a path.
        let (path, member) = match name.find('(') {
            Some(i) if name.ends_with(')') => (&name[..i], &name[i..]),
            _ => (name, ""),
        };
        let path = Path::new(path);
        if path.is_absolute() {
            return Ok(format!("{}{member}", path.display()));
        }
        if let Some(cwd) = self.cwd.as_deref() {
            return Ok(format!("{}{member}", cwd.join(path).display()));
        }
        let cwd = resolve_cwd()?;
        let resolved = format!("{}{member}", cwd.join(path).display());
        self.cwd = Some(cwd);
        Ok(resolved)
    }
}

/// The source path a debug-info object was compiled from.
///
/// Needed for the DEBUG MAP: ld64 does not copy DWARF into the linked image,
/// it emits stabs naming each object file (N_OSO) and the source it came from
/// (N_SO), and the debugger reads the DWARF out of the objects on demand.
/// Nothing else in the object carries that path — clang emits no stabs — so
/// it has to come from the compile unit's `DW_AT_name`.
///
/// Only the first DIE of the first compile unit is read, which is the one
/// attribute this needs; anything unrecognised makes it give up rather than
/// guess, and the caller falls back to the object's own path.
pub fn dwarf_source_path(obj: &MachoObject) -> Option<String> {
    let sect = |name: &str| -> Option<&[u8]> {
        obj.sections
            .iter()
            .find(|s| s.sectname == name && s.segname == "__DWARF")
            .map(|s| obj.section_bytes(s))
    };
    let info = sect("__debug_info")?;
    let abbrev = sect("__debug_abbrev")?;

    // --- compile unit header ---
    let mut p = Cur::new(info);
    let unit_len = p.u32()?;
    if unit_len == 0xffff_ffff {
        return None; // 64-bit DWARF; not worth handling for one string
    }
    let version = p.u16()?;
    let abbrev_off = if version >= 5 {
        let unit_type = p.u8()?;
        let _addr_size = p.u8()?;
        let off = p.u32()?;
        // A skeleton or split unit's dwo_id, or a type unit's signature and
        // type offset, comes before the first DIE.
        p.skip(match unit_type {
            4 | 5 => 8,
            2 | 6 => 12,
            _ => 0,
        })?;
        off
    } else {
        let off = p.u32()?;
        let _addr_size = p.u8()?;
        off
    };

    // --- the abbreviation this DIE uses ---
    let code = p.uleb()?;
    let mut a = Cur::new(abbrev.get(abbrev_off as usize..)?);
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

    // Resolve a `DW_FORM_strx*` index through `.debug_str_offsets`, whose
    // Mach-O section is `__debug_str_offs`. Its header is self-describing —
    // unit_length, version, then two reserved bytes — so the table starts at
    // 8 for DWARF32, which is also what clang writes into
    // `DW_AT_str_offsets_base`. Reading it rather than trusting that
    // attribute matters because the attribute comes AFTER DW_AT_name in the
    // DIE, so it is not yet known here.
    let strx = |index: u64| -> Option<String> {
        let offs = sect("__debug_str_offs")?;
        let mut h = Cur::new(offs);
        let len = h.u32()?;
        if len == 0xffff_ffff {
            return None; // 64-bit DWARF
        }
        if h.u16()? != 5 {
            return None;
        }
        let _reserved = h.u16()?;
        let base = 8usize;
        let at = base.checked_add((index as usize).checked_mul(4)?)?;
        let off = bald_binary_read::read_u32_le(offs, at)? as usize;
        cstr_at(sect("__debug_str")?, off)
    };

    // --- walk this DIE's attributes, collecting the name and the directory --
    //
    // Both, not just the name: DWARF records a compile unit's name exactly as
    // the compiler was given it, so `clang -c d1.c` yields the bare "d1.c".
    // ld64 emits the directory as its own N_SO ahead of the base name, and a
    // debugger has nothing to resolve a relative path against otherwise.
    const DW_AT_NAME: u64 = 0x03;
    const DW_AT_COMP_DIR: u64 = 0x1b;
    let mut name: Option<String> = None;
    let mut comp_dir: Option<String> = None;
    loop {
        let at = a.uleb()?;
        let form = a.uleb()?;
        let implicit = if form == 0x21 { Some(a.sleb()?) } else { None };
        if at == 0 && form == 0 {
            break;
        }
        if at == DW_AT_NAME || at == DW_AT_COMP_DIR {
            let value = match form {
                0x08 => p.cstr().map(|s| s.to_string()), // DW_FORM_string, inline
                0x0e => {
                    // DW_FORM_strp: offset into __debug_str
                    let off = p.u32()? as usize;
                    cstr_at(sect("__debug_str")?, off)
                }
                0x1f => {
                    // DW_FORM_line_strp: offset into __debug_line_str
                    let off = p.u32()? as usize;
                    cstr_at(sect("__debug_line_str")?, off)
                }
                // DW_FORM_strx / strx1..4, what clang emits by default under
                // DWARF 5.
                0x1a => strx(p.uleb()?),
                0x25 => strx(p.u8()? as u64),
                0x26 => strx(p.u16()? as u64),
                0x27 => {
                    let b = [p.u8()?, p.u8()?, p.u8()?, 0];
                    strx(u32::from_le_bytes(b) as u64)
                }
                0x28 => strx(p.u32()? as u64),
                // DW_FORM_implicit_const occupies no bytes in the DIE.
                _ if implicit.is_some() => None,
                // Any other form: step over it, so a later attribute still
                // reads from its own offset.
                _ => {
                    skip_form(&mut p, form)?;
                    None
                }
            };
            if at == DW_AT_NAME {
                name = value;
            } else {
                comp_dir = value;
            }
            if name.is_some() && comp_dir.is_some() {
                break;
            }
            continue;
        }
        // Not it: step over the value.
        if implicit.is_some() {
            continue; // DW_FORM_implicit_const occupies no bytes in the DIE
        }
        skip_form(&mut p, form)?;
    }
    let name = name?;
    Some(match comp_dir {
        Some(dir) if !name.starts_with('/') && !dir.is_empty() => {
            format!("{}/{name}", dir.trim_end_matches('/'))
        }
        _ => name,
    })
}

fn cstr_at(sec: &[u8], off: usize) -> Option<String> {
    let rest = sec.get(off..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..end])
        .ok()
        .map(|s| s.to_string())
}

/// Advance past one attribute value. Returns None for any form whose size
/// cannot be determined, which aborts the whole read rather than desynchronise.
fn skip_form(p: &mut Cur, form: u64) -> Option<()> {
    let n = match form {
        0x01 => 8,                           // addr (64-bit targets only, as here)
        0x0b => 1,                           // data1
        0x05 => 2,                           // data2
        0x06 => 4,                           // data4
        0x07 => 8,                           // data8
        0x1e => 16,                          // data16
        0x08 => return p.cstr().map(|_| ()), // string
        0x09 => p.uleb()? as usize,          // block
        0x0a => p.u8()? as usize,            // block1
        0x03 => p.u16()? as usize,           // block2: a u16 length, then the bytes
        0x04 => p.u32()? as usize,           // block4: a u32 length, then the bytes
        0x0c => 1,                           // flag
        0x19 => 0,                           // flag_present
        0x0d => return p.sleb().map(|_| ()), // sdata
        0x0f => return p.uleb().map(|_| ()), // udata
        0x0e | 0x17 | 0x1f | 0x10 => 4,      // strp, sec_offset, line_strp, ref_addr(32-bit)
        0x11 => 1,                           // ref1
        0x12 => 2,                           // ref2
        0x13 => 4,                           // ref4
        0x14 => 8,                           // ref8
        0x15 => return p.uleb().map(|_| ()), // ref_udata
        0x16 => {
            // indirect: the form itself is in the data
            let f = p.uleb()?;
            return skip_form(p, f);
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
        super::skip_form(&mut p, 0x03).unwrap();
        assert_eq!(p.u8(), Some(0x42));
        let block4 = [2, 0, 0, 0, 0xaa, 0xbb, 0x42];
        let mut p = Cur::new(&block4);
        super::skip_form(&mut p, 0x04).unwrap();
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
        assert_eq!(first, build.join("one.o").display().to_string());
        assert_eq!(second, format!("{}(two.o)", build.join("lib.a").display()));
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
        assert_eq!(path, name);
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
