//! Parsing of the dylibs a Mach-O link binds against: binary dylibs (and a
//! `-bundle_loader` executable) through their export trie or symbol table,
//! and TAPI text stubs (`.tbd`).
use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use std::path::Path;
mod reexports;
mod tbd_v5;
mod yaml;
use bald_macho_fat::{fat_slice_for, is_fat};
use bald_macho_read::{array_bounds, command_iter, filetype, read_at, validate_string_table};
use bald_macho_types::{
    DyldInfoCommand, DylibCommand, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_ID_DYLIB,
    LC_REEXPORT_DYLIB, LC_SUB_CLIENT, LC_SYMTAB, LinkeditDataCommand, MH_BUNDLE, MH_DYLIB, MH_DYLIB_STUB, MH_EXECUTE,
    MachHeader64, Nlist64, SymtabCommand,
};
/// A shared library on the link line: its install name (recorded as an
/// `LC_LOAD_DYLIB` dependency) and the set of symbols it exports.
#[derive(Clone, Default)]
pub struct MachoDylib {
    pub app_extension_unsafe: bool,
    pub warnings: Vec<String>,
    pub dead_strippable: bool,
    pub install_name: String,
    pub exports: Vec<Vec<u8>>,
    /// Weak definitions, wanted or not, require MH_WEAK_DEFINES for coalescing.
    pub weak_exports: Vec<Vec<u8>>,
    pub thread_local_exports: Vec<Vec<u8>>,
    /// Required re-exported install names whose symbols this library republishes.
    pub reexported: Vec<String>,
    /// Packed LC_ID_DYLIB versions; dyld requires at least this compatibility.
    pub compatibility_version: u32,
    pub current_version: u32,
    /// Own exports precede re-exports, preserving their strength when merging.
    pub own_exports: usize,
    /// Later stub documents whose exports follow the root library's own.
    pub inlined: Vec<Inlined>,
    /// Explicit clients permitted to link this library directly.
    pub allowable_clients: Vec<String>,
}
/// A library inlined in a later stub document.
#[derive(Clone, Debug, Default)]
pub struct Inlined {
    pub install_name: String,
    /// Where its exports, and weak exports, sit in the stub's lists.
    pub exports: std::ops::Range<usize>,
    pub weak_exports: std::ops::Range<usize>,
    pub compatibility_version: u32,
    pub current_version: u32,
    /// The stub re-exports it: one of its documents lists it.
    pub reexported: bool,
    /// It names allowable clients, which ld64 never links implicitly.
    pub allowable_clients: bool,
}
pub fn parse_dylib_bytes(
    name: &str,
    whole: &[u8],
    cputype: i32,
    subtype: Option<i32>,
) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype, subtype, false).with_kind(ErrorKind::MalformedInput)
}
/// `parse_dylib_bytes` for the executable a `-bundle_loader` binds to.
pub fn parse_loader_bytes(
    name: &str,
    whole: &[u8],
    cputype: i32,
    subtype: Option<i32>,
) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype, subtype, true).with_kind(ErrorKind::MalformedInput)
}
/// Binary LC_RPATH or target-filtered v5 stub paths, unexpanded. Only a re-export that is not found otherwise
/// needs them, so they are read on that miss rather than with the exports.
pub fn rpaths(whole: &[u8], cputype: i32, subtype: Option<i32>, arch: Option<&str>) -> Vec<String> {
    if tbd_v5::is_json_tbd(whole) {
        return tbd_v5::rpaths(whole, arch);
    }
    bald_macho_tbd_policy::binary_rpaths(whole, cputype, subtype)
}
fn parse_dylib_bytes_impl(
    name: &str,
    whole: &[u8],
    cputype: i32,
    subtype: Option<i32>,
    executable: bool,
) -> Result<MachoDylib> {
    let data = if is_fat(whole) { fat_slice_for(name, whole, cputype, subtype)? } else { whole };
    if !matches!(filetype(data), MH_DYLIB | MH_DYLIB_STUB)
        && !(executable && matches!(filetype(data), MH_EXECUTE | MH_BUNDLE))
    {
        bail!("{name}: not a Mach-O {}", if executable { "executable" } else { "dylib" });
    }
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    if hdr.cputype != cputype {
        bail!("{name}: Mach-O dylib architecture does not match the requested CPU");
    }
    let commands = command_iter(data, &hdr)?;
    let mut install_name = None;
    let mut reexported = Vec::new();
    let mut allowable_clients = Vec::new();
    let mut compatibility_version = 0x1_0000u32;
    let mut current_version = 0x1_0000u32;
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut weak_exports: Vec<Vec<u8>> = Vec::new();
    let mut thread_local_exports = Vec::new();
    let mut has_export_trie = false;
    let mut section_kinds = Vec::new();
    let mut symtab: Option<(usize, usize, usize, usize)> = None; // symoff,nsyms,stroff,strsize
    for (off, lc, command) in commands {
        let cmdsize = command.len();
        match lc.cmd {
            LC_SUB_CLIENT => {
                let start = read_at::<u32>(command, 8, "LC_SUB_CLIENT")? as usize;
                let rest = command.get(start..).filter(|_| start >= 12).context("invalid LC_SUB_CLIENT offset")?;
                let end = memchr::memchr(0, rest).context("unterminated LC_SUB_CLIENT")?;
                allowable_clients.push(std::str::from_utf8(&rest[..end])?.to_owned());
            }
            LC_ID_DYLIB | LC_REEXPORT_DYLIB => {
                let dc: DylibCommand = read_at(command, 0, "LC_ID_DYLIB")?;
                if lc.cmd == LC_ID_DYLIB {
                    compatibility_version = dc.compatibility_version;
                    current_version = dc.current_version;
                }
                let command_end = off + cmdsize;
                let nstart = off
                    .checked_add(dc.name_off as usize)
                    .filter(|&start| start >= off + std::mem::size_of::<DylibCommand>() && start < command_end)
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
                    install_name = Some(dylib_name);
                } else if hdr.flags & bald_macho_types::MH_NO_REEXPORTED_DYLIBS == 0 {
                    // As ld64.lld: the flag promises dyld no re-exports.
                    reexported.push(dylib_name);
                }
            }
            LC_DYLD_INFO_ONLY | LC_DYLD_INFO => {
                let di: DyldInfoCommand = read_at(command, 0, "LC_DYLD_INFO")?;
                has_export_trie = true;
                if di.export_size > 0 {
                    let s = di.export_off as usize;
                    let e = array_bounds(data, s, di.export_size as usize, 1, "export trie")?;
                    let names = bald_macho_export_trie::decode(&data[s..e])
                        .with_context(|| format!("{name}: malformed export trie"))?;
                    exports.extend(names.all);
                    weak_exports.extend(names.weak);
                    thread_local_exports.extend(names.tlv);
                }
            }
            LC_DYLD_EXPORTS_TRIE => {
                let trie: LinkeditDataCommand = read_at(command, 0, "LC_DYLD_EXPORTS_TRIE")?;
                has_export_trie = true;
                if trie.datasize > 0 {
                    let start = trie.dataoff as usize;
                    let end = array_bounds(data, start, trie.datasize as usize, 1, "export trie")?;
                    let names = bald_macho_export_trie::decode(&data[start..end])?;
                    exports.extend(names.all);
                    weak_exports.extend(names.weak);
                    thread_local_exports.extend(names.tlv);
                }
            }
            LC_SYMTAB => {
                let st: SymtabCommand = read_at(command, 0, "LC_SYMTAB")?;
                symtab = Some((st.symoff as usize, st.nsyms as usize, st.stroff as usize, st.strsize as usize));
            }
            _ => {}
        }
    }
    let install_name = match install_name {
        Some(install_name) => install_name,
        None if matches!(filetype(data), MH_EXECUTE | MH_BUNDLE) => name.to_owned(),
        None => bail!("{name}: dylib missing LC_ID_DYLIB load command"),
    };
    // An export command is authoritative even when it exports nothing.
    // Only older dylibs without one use the external-defined symbol table.
    if let Some((symoff, nsyms, stroff, strsize)) = symtab.filter(|_| !has_export_trie) {
        for (_, lc, command) in command_iter(data, &hdr)? {
            if lc.cmd == bald_macho_types::LC_SEGMENT_64 {
                let segment: bald_macho_types::SegmentCommand64 = read_at(command, 0, "segment")?;
                array_bounds(command, 72, segment.nsects as usize, 80, "dylib sections")?;
                for index in 0..segment.nsects as usize {
                    let section: bald_macho_types::Section64 = read_at(command, 72 + index * 80, "section")?;
                    section_kinds.push(section.flags & bald_macho_types::SECTION_TYPE);
                }
            }
        }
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
            if sym.is_stab() || !sym.is_ext() || !(sym.is_defined_sect() || sym.is_absolute()) {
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
            if sym.is_defined_sect()
                && section_kinds.get(sym.n_sect.saturating_sub(1) as usize)
                    == Some(&bald_macho_types::S_THREAD_LOCAL_VARIABLES)
            {
                thread_local_exports.push(rest[..end].to_vec());
            }
            exports.push(rest[..end].to_vec());
        }
    }
    Ok(MachoDylib {
        app_extension_unsafe: hdr.flags & bald_macho_types::MH_APP_EXTENSION_SAFE == 0,
        warnings: Vec::new(),
        dead_strippable: hdr.flags & bald_macho_types::MH_DEAD_STRIPPABLE_DYLIB != 0,
        thread_local_exports,
        install_name,
        own_exports: exports.len(),
        exports,
        weak_exports,
        reexported,
        compatibility_version,
        current_version,
        inlined: Vec::new(),
        allowable_clients,
    })
}
/// Does this file look like a TAPI text stub (.tbd)?
pub fn is_tbd(data: &[u8]) -> bool {
    // Bytes, not text: 64 bytes may end inside a UTF-8 sequence. TAPI v1
    // opens with a bare `---`; the later YAML versions name their tag.
    let head = data[..data.len().min(64)].trim_ascii_start();
    head.starts_with(b"--- !tapi-tbd")
        || (head.starts_with(b"---") && memchr::memmem::find(head, b"\narchs:").is_some())
        || tbd_v5::is_json_tbd(data)
}
pub fn parse_tbd_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl::<true>(path, data, arch, keep, false).with_kind(ErrorKind::MalformedInput)
}
fn parse_tbd_bytes_impl<const EXPORTS: bool>(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
    implicit: bool,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<EXPORTS>(text, arch, keep, implicit)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}
pub fn parse_tbd_implicit(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    metadata: bool,
) -> bald_error::Result<MachoDylib> {
    if metadata {
        parse_tbd_bytes_impl::<false>(path, data, arch, &|_| false, true)
    } else {
        parse_tbd_bytes_impl::<true>(path, data, arch, &|_| true, true)
    }
    .with_kind(ErrorKind::MalformedInput)
}
pub fn parse_tbd_metadata_bytes(path: &Path, data: &[u8], arch: Option<&str>) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl::<false>(path, data, arch, &|_| false, false).with_kind(ErrorKind::MalformedInput)
}
#[doc(hidden)]
pub fn parse_tbd_text<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_text_impl::<EXPORTS>(text, arch, keep, false).with_kind(ErrorKind::MalformedInput)
}
fn parse_tbd_text_impl<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
    implicit: bool,
) -> Result<MachoDylib> {
    if tbd_v5::is_json_tbd(text.as_bytes()) {
        return tbd_v5::parse::<EXPORTS>(text, arch, keep, implicit);
    }
    if bald_macho_tbd_syntax::properties::has_properties(text) {
        return tbd_v5::parse_value::<EXPORTS, false>(
            bald_macho_tbd_policy::property_json(text, arch, implicit)?,
            arch,
            keep,
            implicit,
        );
    }
    yaml::parse_records::<EXPORTS>(text, arch, keep, implicit)
}
