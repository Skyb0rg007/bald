//! Parsing of the dylibs a Mach-O link binds against: binary dylibs (and a
//! `-bundle_loader` executable) through their export trie or symbol table,
//! and TAPI text stubs (`.tbd`).

use anyhow::{Context, Result, bail};
use bald_error::{ErrorKind, ResultExt as _};
use bald_macho_tbd_syntax::schema::SymbolKey as Key;
use std::path::Path;

mod reexports;
mod tbd_v5;
use bald_macho_tbd_syntax::{matches_platform, matches_target, tbd_list, tbd_records, tbd_unquote};

use bald_macho_fat::{fat_slice_for, is_fat};
use bald_macho_read::{array_bounds, command_iter, filetype, read_at, validate_string_table};
use bald_macho_types::{
    DyldInfoCommand, DylibCommand, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY,
    LC_ID_DYLIB, LC_REEXPORT_DYLIB, LC_RPATH, LC_SUB_CLIENT, LC_SUB_FRAMEWORK, LC_SYMTAB,
    LinkeditDataCommand, MH_DYLIB, MH_DYLIB_STUB, MH_EXECUTE, MH_MAGIC_64, MachHeader64, Nlist64,
    SymtabCommand,
};

/// A shared library on the link line: its install name (recorded as an
/// `LC_LOAD_DYLIB` dependency) and the set of symbols it exports.
#[derive(Default)]
pub struct MachoDylib {
    pub install_name: String,
    pub parent_umbrella: String,
    pub exports: Vec<Vec<u8>>,
    /// Weak definitions, wanted or not, require MH_WEAK_DEFINES for coalescing.
    pub weak_exports: Vec<Vec<u8>>,
    pub thread_local_exports: Vec<Vec<u8>>,
    /// Required re-exported install names whose symbols this library republishes.
    pub reexported: Vec<String>,
    /// Packed LC_ID_DYLIB versions; dyld requires at least this compatibility.
    pub compatibility_version: u32,
    pub current_version: u32,
    /// Own exports precede re-exports and retain direct-library binding ownership.
    pub own_exports: usize,
    /// Later stub documents whose exports follow the root library's own.
    pub inlined: Vec<Inlined>,
    /// Explicit clients permitted to link this library directly.
    pub allowable_clients: Vec<String>,
}

/// A library inlined in a text stub, as a later document.
#[derive(Clone, Debug, Default)]
pub struct Inlined {
    pub install_name: String,
    pub parent_umbrella: String,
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

use bald_macho_tbd_syntax::objc_name;

pub fn parse_dylib_bytes(
    name: &str,
    whole: &[u8],
    cputype: i32,
    subtype: Option<i32>,
) -> bald_error::Result<MachoDylib> {
    parse_dylib_bytes_impl(name, whole, cputype, subtype, false)
        .with_kind(ErrorKind::MalformedInput)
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
    if bald_macho_tbd_json_schema::metadata::is_json_tbd(whole) {
        return bald_macho_tbd_json_schema::metadata::rpaths(whole, arch);
    }
    let data = if is_fat(whole) {
        fat_slice_for("", whole, cputype, subtype).unwrap_or(&[])
    } else {
        whole
    };
    let hdr = data
        .get(..32)
        .map(bytemuck::pod_read_unaligned::<MachHeader64>);
    let Some(hdr) = hdr.filter(|hdr| hdr.magic == MH_MAGIC_64) else {
        return Vec::new();
    };
    let Ok(commands) = command_iter(data, &hdr) else {
        return Vec::new();
    };
    commands
        .filter(|(_, lc, _)| lc.cmd == LC_RPATH)
        .filter_map(|(_, _, command)| {
            let offset = u32::from_le_bytes(command.get(8..12)?.try_into().ok()?) as usize;
            let rest = command.get(offset..)?;
            let end = rest
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(rest.len());
            String::from_utf8(rest[..end].to_vec()).ok()
        })
        .collect()
}

fn parse_dylib_bytes_impl(
    name: &str,
    whole: &[u8],
    cputype: i32,
    subtype: Option<i32>,
    executable: bool,
) -> Result<MachoDylib> {
    let data = if is_fat(whole) {
        fat_slice_for(name, whole, cputype, subtype)?
    } else {
        whole
    };
    if !matches!(filetype(data), MH_DYLIB | MH_DYLIB_STUB)
        && !(executable && filetype(data) == MH_EXECUTE)
    {
        bail!(
            "{name}: not a Mach-O {}",
            if executable { "executable" } else { "dylib" }
        );
    }
    // pod_read_unaligned, not from_bytes: a slice of a universal file need
    // not be 4-byte aligned, and from_bytes panics on one that is not.
    let hdr: MachHeader64 = bytemuck::pod_read_unaligned(&data[..32]);
    if hdr.cputype != cputype {
        bail!("{name}: Mach-O dylib architecture does not match the requested CPU");
    }
    let commands = command_iter(data, &hdr)?;
    let mut install_name = name.to_string();
    let mut reexported = Vec::new();
    let mut allowable_clients = Vec::new();
    let mut parent_umbrella = String::new();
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
            LC_SUB_CLIENT | LC_SUB_FRAMEWORK => {
                let start = read_at::<u32>(command, 8, "LC_SUB_CLIENT")? as usize;
                let rest = command
                    .get(start..)
                    .filter(|_| start >= 12)
                    .context("invalid LC_SUB_CLIENT offset")?;
                let end = memchr::memchr(0, rest).context("unterminated LC_SUB_CLIENT")?;
                let value = std::str::from_utf8(&rest[..end])?.to_owned();
                if lc.cmd == LC_SUB_FRAMEWORK {
                    parent_umbrella = value;
                } else {
                    allowable_clients.push(value);
                }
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
                    .filter(|&start| {
                        start >= off + std::mem::size_of::<DylibCommand>() && start < command_end
                    })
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
                symtab = Some((
                    st.symoff as usize,
                    st.nsyms as usize,
                    st.stroff as usize,
                    st.strsize as usize,
                ));
            }
            _ => {}
        }
    }

    // An export command is authoritative even when it exports nothing.
    // Only older dylibs without one use the external-defined symbol table.
    if let Some((symoff, nsyms, stroff, strsize)) = symtab.filter(|_| !has_export_trie) {
        for (_, lc, command) in command_iter(data, &hdr)? {
            if lc.cmd == bald_macho_types::LC_SEGMENT_64 {
                let segment: bald_macho_types::SegmentCommand64 = read_at(command, 0, "segment")?;
                array_bounds(command, 72, segment.nsects as usize, 80, "dylib sections")?;
                for index in 0..segment.nsects as usize {
                    let section: bald_macho_types::Section64 =
                        read_at(command, 72 + index * 80, "section")?;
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
        parent_umbrella,
    })
}

/// Does this file look like a TAPI text stub (.tbd)?
pub fn is_tbd(data: &[u8]) -> bool {
    // Bytes, not text: 64 bytes may end inside a UTF-8 sequence. TAPI v1
    // opens with a bare `---`; the later YAML versions name their tag.
    let head = data[..data.len().min(64)].trim_ascii_start();
    head.starts_with(b"--- !tapi-tbd")
        || (head.starts_with(b"---") && memchr::memmem::find(head, b"\narchs:").is_some())
        || bald_macho_tbd_json_schema::metadata::is_json_tbd(data)
}

pub fn parse_tbd_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl::<true>(path, data, arch, keep).with_kind(ErrorKind::MalformedInput)
}

fn parse_tbd_bytes_impl<const EXPORTS: bool>(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let text = std::str::from_utf8(data).with_context(|| format!("reading {}", path.display()))?;
    parse_tbd_text_impl::<EXPORTS>(text, arch, keep)
        .with_context(|| format!("{}: cannot parse text stub", path.display()))
}

pub fn parse_tbd_metadata_bytes(
    path: &Path,
    data: &[u8],
    arch: Option<&str>,
) -> bald_error::Result<MachoDylib> {
    parse_tbd_bytes_impl::<false>(path, data, arch, &|_| false).with_kind(ErrorKind::MalformedInput)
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
    if bald_macho_tbd_json_schema::metadata::is_json_tbd(text.as_bytes()) {
        return tbd_v5::parse::<EXPORTS>(text, arch, keep);
    }
    if bald_macho_tbd_syntax::properties::has_properties(text) {
        return tbd_v5::parse_value::<EXPORTS, false>(
            bald_macho_tbd_syntax::properties::as_json(text, arch)?,
            arch,
            keep,
        );
    }
    parse_yaml_records::<EXPORTS>(text, arch, keep)
}

// Keep ordinary streaming code separate from the uncommon tree normalization.
#[inline(never)]
fn parse_yaml_records<const EXPORTS: bool>(
    text: &str,
    arch: Option<&str>,
    keep: &dyn Fn(&[u8]) -> bool,
) -> Result<MachoDylib> {
    let arch_matches = |entries: &str| -> bool {
        match arch {
            None => true,
            Some(a) => tbd_list(entries).any(|t| matches_target(a, t)),
        }
    };

    let mut install_name: Option<String> = None;
    let mut inlined: Vec<Inlined> = Vec::new();
    // The document being read: where its exports start, its versions and
    // whether it names allowable clients.
    let mut document = Inlined::default();
    let mut document_install_name: Option<String> = None;
    let mut document_live = true;
    let mut document_tls_start = 0;
    let mut document_reexport_start = 0;
    let mut root_reexported = Vec::new();
    let mut child_ranges = Vec::new();
    // None until the first document states one; a stub that says nothing
    // means 1.0.0, which is what ld64 records.
    let mut tbd_compat: Option<u32> = None;
    let mut tbd_current: Option<u32> = None;
    // -1 so the first `---` makes it 0: the file opens with one.
    let mut doc_index: i32 = -1;
    let mut document_ended = false;
    // Which spelling the objc-class lists use: see `objc_name`.
    let mut tbd_version = 4u32;
    let mut schema_section = "";
    let mut exports: Vec<Vec<u8>> = Vec::new();
    let mut weak_exports: Vec<Vec<u8>> = Vec::new();
    let mut thread_local_exports = Vec::new();
    let mut reexported: Vec<String> = Vec::new();
    let mut allowable_clients = Vec::new();
    let mut parent_umbrella = String::new();
    let mut in_clients = false;
    let mut in_exports = false; // inside an exports:/reexports: block
    // `reexported-libraries` lists LIBRARY PATHS, not symbols, so it needs
    // its own state rather than joining the exports blocks.
    let mut in_reex_libs = false;
    let mut client_entry_live = true;
    let mut client_record_start = 0;
    let mut client_policy_before_record = false;
    let mut entry_live = true; // current "- targets/archs:" entry matches

    for raw in tbd_records(text) {
        let line = raw.trim_end_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if line == "..." {
            document_ended = true;
            continue;
        }
        let explicit_start = line.starts_with("---");
        if explicit_start || document_ended {
            if !document_live {
                exports.truncate(document.exports.start);
                weak_exports.truncate(document.weak_exports.start);
                thread_local_exports.truncate(document_tls_start);
                reexported.truncate(document_reexport_start);
            }
            document_tls_start = thread_local_exports.len();
            if let Some(name) = document_install_name.take() {
                if doc_index == 0 {
                    parent_umbrella = std::mem::take(&mut document.parent_umbrella);
                    install_name = Some(name);
                    root_reexported = std::mem::take(&mut reexported);
                } else if document_live {
                    child_ranges.push(document_reexport_start..reexported.len());
                    inlined.push(end_document(document, name, &exports, &weak_exports));
                }
            }
            document_reexport_start = reexported.len();
            document = Inlined {
                exports: exports.len()..0,
                weak_exports: weak_exports.len()..0,
                compatibility_version: 0x1_0000,
                current_version: 0x1_0000,
                ..Inlined::default()
            };
            in_clients = false;
            in_exports = false; // new document; keep collecting symbols
            in_reex_libs = false;
            doc_index += 1;
            document_live = true;
            entry_live = true;
            // An untagged `---` is TAPI v1. `--- !tapi-tbd-v2` / `-v3` name
            // theirs; a bare `--- !tapi-tbd` has it in `tbd-version:` below.
            tbd_version = if line.contains("!tapi-tbd") { 4 } else { 1 };
            if let Some(v) = line.split("!tapi-tbd-v").nth(1)
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            schema_section = "";
            document_ended = false;
            if explicit_start {
                continue;
            }
        }
        if doc_index < 0 {
            doc_index = 0;
            tbd_version = 1;
        }
        let trimmed = line.trim_start();
        let top_level = !line.starts_with(' ') && !trimmed.starts_with('-');
        if top_level {
            if let Some((key, _)) = trimmed.split_once(':') {
                bald_macho_tbd_syntax::schema::key(tbd_version, "", key)?;
                schema_section = bald_macho_tbd_syntax::schema::section(key);
            }
            entry_live = true;
            in_exports = matches!(trimmed, "exports:" | "reexports:");
            in_reex_libs = trimmed == "reexported-libraries:";
            in_clients = trimmed.starts_with("allowable-clients:")
                || trimmed.starts_with("allowed-clients:");
            if in_clients {
                let value = trimmed.split_once(':').unwrap().1;
                document.allowable_clients |= value.trim_ascii_start().starts_with('[');
                if doc_index <= 0 && document_live {
                    allowable_clients.extend(tbd_list(value).map(str::to_owned));
                }
            }
            if let Some(v) = trimmed.strip_prefix("tbd-version:")
                && let Ok(n) = v.trim().parse::<u32>()
            {
                tbd_version = n;
            }
            if let Some(v) = trimmed
                .strip_prefix("targets:")
                .or_else(|| trimmed.strip_prefix("archs:"))
            {
                document_live &= arch_matches(v);
                if doc_index <= 0 && !document_live {
                    bail!(
                        "text stub is incompatible with architecture {}",
                        arch.unwrap_or_default()
                    );
                }
            }
            if let Some(v) = trimmed.strip_prefix("platform:")
                && let Some((_, platform)) = arch.and_then(|a| a.split_once('-'))
                && !matches_platform(platform, tbd_unquote(v))
            {
                if doc_index <= 0 {
                    bail!("text stub is incompatible with platform {platform}");
                }
                document_live = false;
            }
            if let Some(v) = trimmed.strip_prefix("parent-umbrella:")
                && !v.trim().is_empty()
            {
                document.parent_umbrella = tbd_unquote(v).to_owned();
            }
            if let Some(v) = trimmed.strip_prefix("install-name:") {
                document_install_name = Some(tbd_unquote(v).to_string());
            }
            if let Some(v) = trimmed.strip_prefix("current-version:") {
                document.current_version =
                    bald_macho_tbd_syntax::parse_version(v).context("invalid current-version")?;
                if doc_index <= 0 {
                    tbd_current = Some(document.current_version);
                }
            }
            if let Some(v) = trimmed.strip_prefix("compatibility-version:") {
                document.compatibility_version = bald_macho_tbd_syntax::parse_version(v)
                    .context("invalid compatibility-version")?;
                if doc_index <= 0 {
                    tbd_compat = Some(document.compatibility_version);
                }
            }
            continue;
        }
        if !in_exports
            && let Some((key, _)) = trimmed
                .strip_prefix("- ")
                .unwrap_or(trimmed)
                .split_once(':')
        {
            bald_macho_tbd_syntax::schema::key(tbd_version, schema_section, key.trim())?;
        }
        if schema_section == "parent-umbrella" {
            if let Some((key, value)) = trimmed
                .strip_prefix("- ")
                .unwrap_or(trimmed)
                .split_once(':')
            {
                match key.trim() {
                    "targets" | "archs" => entry_live = arch_matches(value),
                    "umbrella" if entry_live && document_live => {
                        document.parent_umbrella = tbd_unquote(value).to_owned()
                    }
                    _ => {}
                }
            }
            continue;
        }
        if in_clients {
            if trimmed.starts_with("- ") {
                entry_live = true;
                client_record_start = allowable_clients.len();
                client_policy_before_record = document.allowable_clients;
            }
            let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some((key, value)) = body.split_once(':') {
                match key.trim() {
                    // Nonempty targets remain library-wide, including foreign ones.
                    "targets" | "archs" => {
                        entry_live = tbd_list(value).next().is_some();
                        if !entry_live {
                            allowable_clients.truncate(client_record_start);
                            document.allowable_clients = client_policy_before_record;
                        }
                    }
                    "clients" if document_live && entry_live => {
                        document.allowable_clients = true;
                        if doc_index <= 0 {
                            allowable_clients.extend(tbd_list(value).map(str::to_owned));
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        if in_reex_libs {
            if trimmed.starts_with("- ") {
                entry_live = true;
            }
            let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some((key, value)) = body.split_once(':') {
                match key.trim() {
                    "targets" | "archs" => entry_live = arch_matches(value),
                    "libraries" if document_live && entry_live => {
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
        if trimmed.starts_with("- ") {
            entry_live = true;
            client_entry_live = true;
            client_record_start = allowable_clients.len();
            client_policy_before_record = document.allowable_clients;
        }
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key, value)) = body.split_once(':') else {
            continue;
        };
        let field =
            bald_macho_tbd_syntax::schema::symbol(tbd_version, key.trim()).ok_or_else(|| {
                anyhow::anyhow!("unknown key `{}` in TBD v{tbd_version} exports", key.trim())
            })?;
        match field {
            Key::Targets => {
                entry_live = arch_matches(value);
                client_entry_live = tbd_list(value).next().is_some();
                if !client_entry_live {
                    allowable_clients.truncate(client_record_start);
                    document.allowable_clients = client_policy_before_record;
                }
            }
            Key::Clients if document_live && client_entry_live => {
                document.allowable_clients = true;
                if doc_index <= 0 {
                    allowable_clients.extend(tbd_list(value).map(str::to_owned));
                }
            }
            // TAPI v1-v3 list re-exported libraries inside the exports
            // entries; v4 moved them to `reexported-libraries`.
            Key::Reexports if document_live && entry_live => {
                reexported.extend(tbd_list(value).map(str::to_string))
            }
            Key::Weak if document_live && entry_live => {
                for name in tbd_list(value) {
                    weak_exports.push(name.as_bytes().to_vec());
                    if EXPORTS && keep(name.as_bytes()) {
                        exports.push(name.as_bytes().to_vec());
                    }
                }
            }
            Key::Symbols | Key::Tls if document_live && entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    if keep(name.as_bytes()) {
                        if field == Key::Tls {
                            thread_local_exports.push(name.as_bytes().to_vec());
                        }
                        exports.push(name.as_bytes().to_vec());
                    }
                }
            }
            Key::Classes if document_live && entry_live && EXPORTS => {
                for name in tbd_list(value) {
                    let name = objc_name(name, tbd_version);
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
            Key::Ivars | Key::Eh if document_live && entry_live && EXPORTS => {
                let prefix = if field == Key::Ivars {
                    "_OBJC_IVAR_$_"
                } else {
                    "_OBJC_EHTYPE_$_"
                };
                for name in tbd_list(value) {
                    let v = format!("{prefix}{}", objc_name(name, tbd_version)).into_bytes();
                    if keep(&v) {
                        exports.push(v);
                    }
                }
            }
            Key::Clients
            | Key::Reexports
            | Key::Weak
            | Key::Symbols
            | Key::Tls
            | Key::Classes
            | Key::Ivars
            | Key::Eh => {}
        }
    }

    if !document_live {
        exports.truncate(document.exports.start);
        weak_exports.truncate(document.weak_exports.start);
        thread_local_exports.truncate(document_tls_start);
        reexported.truncate(document_reexport_start);
    }
    if let Some(name) = document_install_name {
        if doc_index <= 0 {
            parent_umbrella = std::mem::take(&mut document.parent_umbrella);
            install_name = Some(name);
            root_reexported = std::mem::take(&mut reexported);
        } else if document_live {
            child_ranges.push(document_reexport_start..reexported.len());
            inlined.push(end_document(document, name, &exports, &weak_exports));
        }
    }

    let install_name =
        install_name.ok_or_else(|| anyhow::anyhow!("text stub has no install-name"))?;
    let mut dylib = MachoDylib {
        thread_local_exports,
        reexported: root_reexported,
        install_name,
        own_exports: exports.len(),
        exports,
        weak_exports,
        compatibility_version: tbd_compat.unwrap_or(0x1_0000),
        current_version: tbd_current.unwrap_or(0x1_0000),
        inlined,
        allowable_clients,
        parent_umbrella,
    };
    reexports::resolve(&mut dylib, &mut reexported, &child_ranges);
    Ok(dylib)
}

/// An inlined document read to its end: its exports run to the lists' ends.
fn end_document(
    mut document: Inlined,
    name: String,
    exports: &[Vec<u8>],
    weak: &[Vec<u8>],
) -> Inlined {
    document.install_name = name;
    document.exports.end = exports.len();
    document.weak_exports.end = weak.len();
    document
}
