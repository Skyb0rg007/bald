//! Parsing of Mach-O 64-bit relocatable object files (arm64 / x86-64).
//!
//! We read the whole object into memory and index its segments' sections,
//! symbol table (nlist_64 + string table) and per-section relocation arrays.
//! Mach-O objects carry a single anonymous `LC_SEGMENT_64` holding every
//! section; we flatten that into one section list.

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use std::path::Path;

use bald_macho::{
    DyldInfoCommand, DylibCommand, EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_ID_DYLIB, LC_SYMTAB, LoadCommand, MH_DYLIB, MachHeader64, Nlist64,
    SymtabCommand,
};
use bald_macho_fat::{fat_slice, is_fat};

use bald_macho_read::{array_bounds, filetype, read_at, validate_string_table};
/// A shared library on the link line: its install name (recorded as an
/// `LC_LOAD_DYLIB` dependency) and the set of symbols it exports.
pub struct MachoDylib {
    pub install_name: String,
    pub exports: Vec<Vec<u8>>,
    /// The exports that are weak definitions, whether wanted or not. An
    /// image defining one of these, like an `operator new` replacement, must
    /// advertise MH_WEAK_DEFINES so dyld coalesces the library's uses to it.
    pub weak_exports: Vec<Vec<u8>>,
    /// `reexported-libraries` from a text stub: install names whose exports
    /// this library republishes as its own.
    ///
    /// Following these is not optional. `Foundation.tbd` declares barely any
    /// Objective-C classes itself — `NSArray`, `NSData`, `NSDictionary` and
    /// most of the rest live in `CoreFoundation.tbd`, which Foundation
    /// re-exports — so a link that stops at the first stub cannot resolve
    /// `_OBJC_CLASS_$_NSArray` and no Objective-C program links.
    pub reexported: Vec<String>,
    /// The dependency's own LC_ID_DYLIB versions, packed. A client records
    /// these in its LC_LOAD_DYLIB, and dyld refuses at load time to satisfy
    /// it with a library whose compatibility version is LOWER. Hardcoding
    /// 1.0.0 here defeats that check silently.
    pub compatibility_version: u32,
    pub current_version: u32,
    /// How many of `exports` are the library's own, before those of the
    /// libraries it re-exports. A library loaded directly binds its own
    /// symbols rather than an umbrella that re-exports them, as in Apple
    /// `ld`, where `_objc_msgSend` binds to libobjc, not to Foundation.
    pub own_exports: usize,
}

/// A dotted-decimal version (`3`, `1.2`, `1.2.3`) as Mach-O packs it: 16 bits
/// of major, 8 each of minor and patch.
fn parse_dotted(v: &str) -> Option<u32> {
    let mut it = v.trim().split('.');
    let major: u32 = it.next()?.trim().parse().ok()?;
    let minor: u32 = it.next().map_or(Ok(0), |t| t.trim().parse()).ok()?;
    let patch: u32 = it.next().map_or(Ok(0), |t| t.trim().parse()).ok()?;
    if major > 0xffff || minor > 0xff || patch > 0xff {
        return None;
    }
    Some((major << 16) | (minor << 8) | patch)
}

pub fn parse_dylib_bytes(name: &str, whole: &[u8], cputype: i32) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype, false).with_kind(ErrorKind::MalformedInput)
}

/// `parse_dylib_bytes` for a `-bundle_loader`: an executable whose exports
/// a bundle may bind to.
pub fn parse_loader_bytes(
    name: &str,
    whole: &[u8],
    cputype: i32,
) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype, true).with_kind(ErrorKind::MalformedInput)
}

fn parse_dylib_bytes_impl(
    name: &str,
    whole: &[u8],
    cputype: i32,
    executable: bool,
) -> Result<MachoDylib> {
    let data = if is_fat(whole) {
        fat_slice(name, whole, cputype)?
    } else {
        whole
    };
    if filetype(data) != MH_DYLIB && !(executable && filetype(data) == bald_macho::MH_EXECUTE) {
        bail!(
            "{name}: not a Mach-O {}",
            if executable { "executable" } else { "dylib" }
        );
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file
    // starts wherever that file's index says, so `data` is no longer
    // guaranteed to be the head of a page-aligned mapping — and
    // from_bytes PANICS on a slice not aligned to the header's 4 bytes.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    let mut install_name = name.to_string();
    let mut reexported = Vec::new();
    let mut compatibility_version = 0x1_0000u32;
    let mut current_version = 0x1_0000u32;
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut weak_exports: Vec<Vec<u8>> = Vec::new();
    let mut symtab: Option<(usize, usize, usize, usize)> = None; // symoff,nsyms,stroff,strsize

    let mut off = 32usize;
    for _ in 0..hdr.ncmds {
        if off + 8 > data.len() {
            bail!("{name}: truncated load commands");
        }
        let lc: LoadCommand = read_at(data, off, "load command")?;
        let cmdsize = lc.cmdsize as usize;
        if cmdsize < 8 || off + cmdsize > data.len() {
            bail!("{name}: bad load command size");
        }
        match lc.cmd {
            LC_ID_DYLIB | bald_macho::LC_REEXPORT_DYLIB => {
                let dc: DylibCommand = read_at(data, off, "LC_ID_DYLIB")?;
                if lc.cmd == LC_ID_DYLIB {
                    compatibility_version = dc.compatibility_version;
                    current_version = dc.current_version;
                }
                let command_end = off + cmdsize;
                let nstart = off
                    .checked_add(dc.name_off as usize)
                    .filter(|&start| start >= off && start < command_end)
                    .with_context(|| format!("{name}: bad LC_ID_DYLIB name offset"))?;
                let rest = &data[nstart..command_end];
                let end = rest
                    .iter()
                    .position(|&byte| byte == 0)
                    .with_context(|| format!("{name}: unterminated LC_ID_DYLIB name"))?;
                let dylib_name = std::str::from_utf8(&rest[..end])
                    .with_context(|| format!("{name}: LC_ID_DYLIB name is not UTF-8"))?
                    .to_owned();
                if lc.cmd == LC_ID_DYLIB {
                    install_name = dylib_name;
                } else {
                    reexported.push(dylib_name);
                }
            }
            LC_DYLD_INFO_ONLY | LC_DYLD_INFO => {
                let di: DyldInfoCommand = read_at(data, off, "LC_DYLD_INFO")?;
                if di.export_size > 0 {
                    let s = di.export_off as usize;
                    let e = array_bounds(data, s, di.export_size as usize, 1, "export trie")?;
                    let names = decode_export_trie(&data[s..e])
                        .with_context(|| format!("{name}: malformed export trie"))?;
                    exports.extend(names.all);
                    weak_exports.extend(names.weak);
                }
            }
            LC_SYMTAB => {
                let st: SymtabCommand = read_at(data, off, "LC_SYMTAB")?;
                symtab = Some((
                    st.symoff as usize,
                    st.nsyms as usize,
                    st.stroff as usize,
                    st.strsize as usize,
                ));
            }
            _ => {}
        }
        off += cmdsize;
    }

    // If the export trie was empty, fall back to external-defined symtab
    // entries (e.g. a stripped-info dylib).
    if let Some((symoff, nsyms, stroff, strsize)) = symtab.filter(|_| exports.is_empty()) {
        array_bounds(data, symoff, nsyms, 16, "dylib symbol table")?;
        let strtab_end = array_bounds(data, stroff, strsize, 1, "dylib string table")?;
        let strtab = &data[stroff..strtab_end];
        validate_string_table(name, strtab, "dylib string table")?;
        for i in 0..nsyms {
            let sym: Nlist64 = read_at(data, symoff + i * 16, "dylib symbol")?;
            if sym.n_strx as usize >= strtab.len() {
                let offset = sym.n_strx;
                bail!("{name}: dylib symbol {i} name offset {offset} is outside its string table");
            }
            if sym.is_stab() || !sym.is_ext() || !sym.is_defined_sect() {
                continue;
            }
            if sym.n_strx == 0 {
                bail!("{name}: exported dylib symbol {i} has an empty name");
            }
            let base = stroff + sym.n_strx as usize;
            let rest = &data[base..strtab_end];
            let end = rest.iter().position(|&b| b == 0).unwrap();
            if sym.is_weak_def() {
                weak_exports.push(rest[..end].to_vec());
            }
            exports.push(rest[..end].to_vec());
        }
    }

    Ok(MachoDylib {
        install_name,
        own_exports: exports.len(),
        exports,
        weak_exports,
        reexported,
        compatibility_version,
        current_version,
    })
}

/// Walk an export trie, collecting the full exported symbol names.
/// An export trie's names, and separately those that are weak definitions.
#[derive(Debug, Default, PartialEq)]
struct TrieNames {
    all: Vec<Vec<u8>>,
    weak: Vec<Vec<u8>>,
}

fn decode_export_trie(blob: &[u8]) -> Result<TrieNames> {
    fn read_uleb(blob: &[u8], pos: &mut usize) -> Result<u64> {
        bald_binary_read::leb128::read_uleb128(blob, pos).map_err(|error| match error {
            bald_binary_read::leb128::Leb128Error::Truncated => anyhow::anyhow!("truncated ULEB"),
            _ => anyhow::anyhow!("overflowing ULEB"),
        })
    }

    fn walk(
        blob: &[u8],
        node: usize,
        prefix: &mut Vec<u8>,
        out: &mut TrieNames,
        visited: &mut [bool],
        depth: usize,
    ) -> Result<()> {
        if depth > 4096 {
            bail!("export trie exceeds maximum depth");
        }
        let Some(was_visited) = visited.get_mut(node) else {
            bail!("export-trie child offset {node:#x} is out of range");
        };
        if *was_visited {
            bail!("export trie contains a cycle or shared child at {node:#x}");
        }
        *was_visited = true;

        let mut pos = node;
        let term_size = usize::try_from(read_uleb(blob, &mut pos)?)
            .context("export-trie terminal size exceeds memory")?;
        let after_term = pos
            .checked_add(term_size)
            .filter(|&after_term| after_term <= blob.len())
            .context("export-trie terminal extends past end of data")?;
        if term_size > 0 {
            // A full name ends here (skip re-exports for now, which carry a
            // different flags encoding; a plain export is enough for imports).
            out.all.push(prefix.to_vec());
            let mut flags_at = after_term - term_size;
            if read_uleb(blob, &mut flags_at)? & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0 {
                out.weak.push(prefix.to_vec());
            }
        }
        let mut p = after_term;
        let child_count = *blob
            .get(p)
            .context("export-trie node is missing its child count")?;
        p += 1;
        for _ in 0..child_count {
            // Edge substring (NUL-terminated), then child node offset (ULEB).
            let start = p;
            let edge_len =
                memchr::memchr(0, &blob[start..]).context("unterminated export-trie edge")?;
            p = start + edge_len;
            let prefix_len = prefix.len();
            prefix.extend_from_slice(&blob[start..p]);
            p += 1; // skip NUL
            let child = usize::try_from(read_uleb(blob, &mut p)?)
                .context("export-trie child offset exceeds memory")?;
            walk(blob, child, prefix, out, visited, depth + 1)?;
            prefix.truncate(prefix_len);
        }
        Ok(())
    }

    let mut out = TrieNames::default();
    let mut prefix = Vec::new();
    let mut visited = vec![false; blob.len()];
    walk(blob, 0, &mut prefix, &mut out, &mut visited, 0)?;
    Ok(out)
}

/// Does this file look like a TAPI text stub (.tbd)?
pub fn is_tbd(data: &[u8]) -> bool {
    let head = &data[..data.len().min(64)];
    let Ok(s) = std::str::from_utf8(head) else {
        return false;
    };
    s.trim_start().starts_with("--- !tapi-tbd")
}

pub fn parse_tbd_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl(path, data, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_bytes_impl(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<true>(text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_metadata_bytes_impl(path, data, arch).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_metadata_bytes_impl(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<false>(text, arch, &|_| false)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

fn tbd_unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .or_else(|| {
            value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .unwrap_or(value)
}

fn tbd_list(value: &str) -> impl Iterator<Item = &str> {
    let inner = value
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(value);
    inner
        .split(',')
        .map(tbd_unquote)
        .filter(|item| !item.is_empty())
}

fn tbd_records(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut specials = memchr::memchr3_iter(b'[', b']', b'\n', bytes);
    std::iter::from_fn(move || {
        for offset in specials.by_ref() {
            match bytes[offset] {
                b'[' => depth += 1,
                b']' => depth = (depth - 1).max(0),
                b'\n' if depth == 0 => {
                    let record = &text[start..offset];
                    start = offset + 1;
                    return Some(record);
                }
                _ => {}
            }
        }
        if start < bytes.len() {
            let record = &text[start..];
            start = bytes.len();
            Some(record)
        } else {
            None
        }
    })
}

#[doc(hidden)]
pub fn parse_tbd_text<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_text_impl::<EXPORTS>(text, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_text_impl<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    // v4 targets are "<arch>-<platform>"; v2/v3 archs are bare arch names.
    let arch_matches = |entries: &str| -> bool {
        match arch {
            None => true,
            Some(a) => tbd_list(entries).any(|t| t == a || t.split('-').next() == Some(a)),
        }
    };

    let mut install_name: Option<String> = None;
    let mut embedded_install_names: Vec<String> = Vec::new();
    let mut document_install_name: Option<String> = None;
    let mut document_live = true;
    // None until the first document states one; a stub that says nothing
    // means 1.0.0, which is what ld64 records.
    let mut tbd_compat: Option<u32> = None;
    let mut tbd_current: Option<u32> = None;
    // -1 so the first `---` makes it 0: the file opens with one.
    let mut doc_index: i32 = -1;
    // Which spelling the objc-class lists use. tbd v2 wrote class names with
    // the leading underscore already attached (`_NSObject`); v3 and later
    // write them bare (`NSObject`). Stripping unconditionally is wrong for
    // any class whose name genuinely BEGINS with an underscore — Swift's
    // runtime is full of them (`_TtCs12_SwiftObject`), and turning that into
    // `_OBJC_CLASS_$_TtCs12_SwiftObject` left every Swift program with an
    // undefined symbol.
    let mut tbd_version = 4u32;
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut weak_exports: Vec<Vec<u8>> = Vec::new();
    let mut reexported: Vec<String> = Vec::new();
    let mut in_exports = false; // inside an exports:/reexports: block
    // `reexported-libraries` lists LIBRARY PATHS, not symbols, so it needs
    // its own state rather than joining the exports blocks.
    let mut in_reex_libs = false;
    let mut entry_live = true; // current "- targets/archs:" entry matches

    for raw in tbd_records(text) {
        let line = raw.trim_end();
        if line.starts_with("---") {
            if let Some(name) = document_install_name.take() {
                if doc_index == 0 {
                    install_name = Some(name);
                } else if document_live {
                    embedded_install_names.push(name);
                }
            }
            in_exports = false; // new document; keep collecting symbols
            in_reex_libs = false;
            doc_index += 1;
            document_live = true;
            // `--- !tapi-tbd-v2` / `-v3`; a bare `--- !tapi-tbd` carries its
            // version in the `tbd-version:` key below.
            if let Some(v) = line.split("!tapi-tbd-v").nth(1)
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            continue;
        }
        let trimmed = line.trim_start();
        let top_level = !line.starts_with(' ') && !trimmed.starts_with('-');
        if top_level {
            in_exports = matches!(trimmed, "exports:" | "reexports:");
            in_reex_libs = trimmed == "reexported-libraries:";
            if let Some(v) = trimmed.strip_prefix("tbd-version:")
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            if let Some(v) = trimmed
                .strip_prefix("targets:")
                .or_else(|| trimmed.strip_prefix("archs:"))
            {
                document_live = arch_matches(v);
            }
            if let Some(v) = trimmed.strip_prefix("install-name:") {
                document_install_name = Some(tbd_unquote(v).to_string());
            }
            // A client records these in its LC_LOAD_DYLIB and dyld enforces
            // them at load time. Written dotted-decimal, and a stub may give
            // only a major ("1319").
            //
            // FIRST DOCUMENT only, not first occurrence. A .tbd holds one
            // document per library it re-exports — libSystem.tbd has dozens —
            // and its own document declares no compatibility version at all
            // while document 8 declares 0. Taking the first match anywhere
            // therefore recorded 0.0.0 for libSystem, which tells dyld to
            // accept any version of it.
            if doc_index == 0 {
                if let Some(v) = trimmed.strip_prefix("current-version:") {
                    tbd_current = parse_dotted(tbd_unquote(v));
                }
                if let Some(v) = trimmed.strip_prefix("compatibility-version:") {
                    tbd_compat = parse_dotted(tbd_unquote(v));
                }
            }
            continue;
        }
        if in_reex_libs {
            let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some((key, value)) = body.split_once(':') {
                match key.trim() {
                    "targets" | "archs" => entry_live = arch_matches(value),
                    "libraries" if entry_live => {
                        reexported.extend(tbd_list(value).map(str::to_string))
                    }
                    _ => {}
                }
            }
            continue;
        }
        if !in_exports {
            continue;
        }
        // Inside an exports block: entries start with "- "; keys may sit on
        // the same line as the dash.
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key, value)) = body.split_once(':') else {
            continue;
        };
        match key.trim() {
            "targets" | "archs" => entry_live = arch_matches(value),
            "weak-symbols" | "weak-def-symbols" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    weak_exports.push(name.as_bytes().to_vec());
                    if keep(name.as_bytes()) {
                        exports.push(name.as_bytes().to_vec());
                    }
                }
            }
            "symbols" | "thread-local-symbols" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    if keep(name.as_bytes()) {
                        exports.push(name.as_bytes().to_vec());
                    }
                }
            }
            "objc-classes" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    // Only v2 attached the underscore; later versions mean it
                    // literally (see `tbd_version`).
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    for v in [
                        format!("_OBJC_CLASS_$_{name}").into_bytes(),
                        format!("_OBJC_METACLASS_$_{name}").into_bytes(),
                    ] {
                        if keep(&v) {
                            exports.push(v);
                        }
                    }
                }
            }
            "objc-ivars" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    let v = format!("_OBJC_IVAR_$_{name}").into_bytes();
                    if keep(&v) {
                        exports.push(v);
                    }
                }
            }
            "objc-eh-types" if entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    let name = if tbd_version <= 2 {
                        name.strip_prefix('_').unwrap_or(name)
                    } else {
                        name
                    };
                    let v = format!("_OBJC_EHTYPE_$_{name}").into_bytes();
                    if keep(&v) {
                        exports.push(v);
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(name) = document_install_name {
        if doc_index <= 0 {
            install_name = Some(name);
        } else if document_live {
            embedded_install_names.push(name);
        }
    }

    reexported.retain(|name| {
        !embedded_install_names
            .iter()
            .any(|embedded| embedded == name)
    });
    let install_name =
        install_name.ok_or_else(|| anyhow::anyhow!("text stub has no install-name"))?;
    Ok(MachoDylib {
        reexported,
        install_name,
        own_exports: exports.len(),
        exports,
        weak_exports,
        compatibility_version: tbd_compat.unwrap_or(0x1_0000),
        current_version: tbd_current.unwrap_or(0x1_0000),
    })
}

#[cfg(test)]
mod export_trie_tests {
    use super::decode_export_trie;

    #[test]
    fn decodes_export_names() {
        // Root: one `_foo` edge to a terminal leaf at offset 8.
        let blob = [0, 1, b'_', b'f', b'o', b'o', 0, 8, 2, 0, 1, 0];
        assert_eq!(decode_export_trie(&blob).unwrap().all, [b"_foo".to_vec()]);
    }

    #[test]
    fn rejects_truncated_uleb() {
        assert!(decode_export_trie(&[0x80]).is_err());
    }

    #[test]
    fn rejects_overflowing_uleb() {
        assert!(decode_export_trie(&[0x81; 11]).is_err());
    }

    #[test]
    fn rejects_unterminated_edge() {
        assert!(decode_export_trie(&[0, 1, b'x']).is_err());
    }

    #[test]
    fn rejects_cycles() {
        assert!(decode_export_trie(&[0, 1, b'x', 0, 0]).is_err());
    }
}
