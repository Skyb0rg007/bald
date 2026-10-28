//! In-process conversion for ordinary resources with default metadata.
//! Extended metadata retains the SDK converter path.
//! Wire layouts:
//! https://learn.microsoft.com/en-us/windows/win32/menurc/resourceheader
//! https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-rsrc-section
use std::collections::BTreeMap;

use bald_binary_read::{read_u16_le as u16_at, read_u32_le as u32_at};

type Languages<'a> = BTreeMap<u16, (&'a [u8], u32)>;
// Strings precede integer IDs in PE resource directories.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Name {
    String(Vec<u16>),
    Id(u16),
}
type Names<'a> = BTreeMap<Name, Languages<'a>>;

/// One resource: its type, name and language path, payload and code page.
pub(super) struct Resource<'a> {
    pub typ: Name,
    pub name: Name,
    pub language: u16,
    pub data: &'a [u8],
    pub codepage: u32,
}

fn name(bytes: &[u8], at: &mut usize) -> Option<Name> {
    let first = u16_at(bytes, *at)?;
    *at = at.checked_add(2)?;
    if first == 0xffff {
        let id = u16_at(bytes, *at)?;
        *at = at.checked_add(2)?;
        return Some(Name::Id(id));
    }
    let mut chars = Vec::new();
    let mut ch = first;
    while ch != 0 {
        if chars.len() == u16::MAX as usize {
            return None;
        }
        chars.push(ch);
        ch = u16_at(bytes, *at)?;
        *at = at.checked_add(2)?;
    }
    Some(Name::String(chars))
}

#[inline(never)]
fn describe_id(id: u16, typ: bool) -> String {
    // Types 1 to 24; `-` has no name.
    #[rustfmt::skip]
    const TYPES: [&str; 24] = [
        "CURSOR", "BITMAP", "ICON", "MENU",
        "DIALOG", "STRINGTABLE", "FONTDIR", "FONT",
        "ACCELERATOR", "RCDATA", "MESSAGETABLE", "GROUP_CURSOR",
        "-", "GROUP_ICON", "-", "VERSIONINFO",
        "DLGINCLUDE", "-", "PLUGPLAY", "VXD",
        "ANICURSOR", "ANIICON", "HTML", "MANIFEST",
    ];
    match TYPES.get(usize::from(id).wrapping_sub(1)) {
        Some(&known) if typ && known != "-" => format!("{known} (ID {id})"),
        _ => format!("ID {id}"),
    }
}

/// A resource type or name as lld-link's duplicate diagnostic shows it.
fn describe(name: &Name, typ: bool) -> String {
    match name {
        Name::Id(id) => describe_id(*id, typ),
        Name::String(chars) => format!(
            "\"{}\"",
            String::from_utf16(chars)
                .unwrap_or_else(|_| "(failed conversion from UTF16)".to_owned())
        ),
    }
}

fn named_entry<'a>(
    out: &mut [u8],
    strings: &mut Vec<(usize, &'a [u16])>,
    at: usize,
    name: &'a Name,
    offset: usize,
) -> Option<()> {
    let id = match name {
        Name::Id(id) => *id,
        Name::String(chars) => {
            strings.push((at, chars));
            0
        }
    };
    entry(out, at, id, offset, true)
}

pub(super) fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
pub(super) fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn align4(size: usize) -> Option<usize> {
    Some(size.checked_add(3)? & !3)
}
fn directory(out: &mut Vec<u8>, count: usize, named: usize) -> Option<usize> {
    let count = u16::try_from(count).ok()?;
    let at = out.len();
    out.resize(at.checked_add(16 + usize::from(count) * 8)?, 0);
    put16(out, at + 12, u16::try_from(named).ok()?);
    put16(out, at + 14, count - u16::try_from(named).ok()?);
    Some(at)
}
fn entry(out: &mut [u8], at: usize, id: u16, offset: usize, child: bool) -> Option<()> {
    let offset = u32::try_from(offset).ok()?;
    if offset >= 0x8000_0000 {
        return None;
    }
    put32(out, at, u32::from(id));
    put32(out, at + 4, offset | if child { 0x8000_0000 } else { 0 });
    Some(())
}

/// The resources of a `.res` file, or `None` unless it is one this
/// converter handles (default metadata only).
fn res_resources(bytes: &[u8]) -> Option<Vec<Resource<'_>>> {
    // The canonical null resource header distinguishes .res from COFF.
    if bytes.get(..32)?
        != [
            0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0,
        ]
    {
        return None;
    }
    let mut resources = Vec::new();
    let mut at = 32;
    while at < bytes.len() {
        let size = u32_at(bytes, at)? as usize;
        let header_size = u32_at(bytes, at.checked_add(4)?)? as usize;
        let start = at.checked_add(header_size)?;
        let header = bytes.get(at..start)?;
        let mut pos = 8;
        let typ = name(header, &mut pos)?;
        let name = name(header, &mut pos)?;
        pos = align4(pos)?;
        if pos.checked_add(16)? != header.len()
            || u32_at(header, pos)? != 0
            || u32_at(header, pos + 8)? != 0
            || u32_at(header, pos + 12)? != 0
        {
            return None;
        }
        let language = u16_at(header, pos + 6)?;
        let end = start.checked_add(size)?;
        let data = bytes.get(start..end)?;
        resources.push(Resource {
            typ,
            name,
            language,
            data,
            codepage: 0,
        });
        at = align4(end)?;
        if at > bytes.len() && end != bytes.len() {
            return None;
        }
    }
    Some(resources)
}

/// Each repeated resource key keeps its first definition and adds a
/// description, naming both inputs as lld-link does, to `duplicates`.
/// `precompiled` (the trees of COFF objects, by object name) come before
/// the `.res` `inputs`, as lld-link merges them.
pub(super) fn object<'a>(
    inputs: &'a [Vec<u8>],
    names: &[std::path::PathBuf],
    precompiled: Vec<(String, Vec<Resource<'a>>)>,
    machine: u16,
    timestamp: u32,
    mingw: bool,
    duplicates: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let mut sources = precompiled;
    for (input, bytes) in inputs.iter().enumerate() {
        let name = names
            .get(input)
            .map_or_else(String::new, |path| path.display().to_string());
        sources.push((name, res_resources(bytes)?));
    }
    let mut types: BTreeMap<Name, Names<'_>> = BTreeMap::new();
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    for (source, resources) in sources {
        for resource in resources {
            let key = format!(
                "type {}/name {}/language {}",
                describe(&resource.typ, true),
                describe(&resource.name, false),
                resource.language
            );
            let languages = types
                .entry(resource.typ)
                .or_default()
                .entry(resource.name)
                .or_default();
            if let std::collections::btree_map::Entry::Vacant(slot) =
                languages.entry(resource.language)
            {
                slot.insert((resource.data, resource.codepage));
                owners.insert(key, source.clone());
            } else {
                duplicates.push(format!(
                    "duplicate resource: {key}, in {} and in {source}",
                    owners[&key],
                ));
            }
        }
    }
    if mingw && let Some(names) = types.get_mut(&Name::Id(24)) {
        for languages in names.values_mut() {
            if languages.len() > 1 {
                languages.remove(&0);
            }
        }
    }
    if types.is_empty() {
        return None;
    }
    let mut resource = Vec::new();
    let root = directory(
        &mut resource,
        types.len(),
        types
            .keys()
            .filter(|k| matches!(k, Name::String(_)))
            .count(),
    )?;
    let mut strings = Vec::new();
    let mut leaves = Vec::new();
    for (ti, (typ, names)) in types.iter().enumerate() {
        let type_dir = directory(
            &mut resource,
            names.len(),
            names
                .keys()
                .filter(|k| matches!(k, Name::String(_)))
                .count(),
        )?;
        named_entry(
            &mut resource,
            &mut strings,
            root + 16 + ti * 8,
            typ,
            type_dir,
        )?;
        for (ni, (name, languages)) in names.iter().enumerate() {
            let name_dir = directory(&mut resource, languages.len(), 0)?;
            named_entry(
                &mut resource,
                &mut strings,
                type_dir + 16 + ni * 8,
                name,
                name_dir,
            )?;
            for (li, (&language, &(data, codepage))) in languages.iter().enumerate() {
                leaves.push((name_dir + 16 + li * 8, language, data, codepage));
            }
        }
    }
    for (at, chars) in strings {
        let offset = u32::try_from(resource.len()).ok()?;
        if offset >= 0x8000_0000 {
            return None;
        }
        put32(&mut resource, at, offset | 0x8000_0000);
        resource.extend_from_slice(&u16::try_from(chars.len()).ok()?.to_le_bytes());
        for ch in chars {
            resource.extend_from_slice(&ch.to_le_bytes());
        }
    }
    resource.resize(align4(resource.len())?, 0);
    let mut data_entries = Vec::with_capacity(leaves.len());
    for (at, language, data, codepage) in leaves {
        let offset = resource.len();
        resource.resize(offset.checked_add(16)?, 0);
        entry(&mut resource, at, language, offset, false)?;
        put32(&mut resource, offset + 4, u32::try_from(data.len()).ok()?);
        put32(&mut resource, offset + 8, codepage);
        data_entries.push((offset, data));
    }
    // Each resource's data is 8-byte aligned, as cvtres and lld-link align it.
    for &(at, data) in &data_entries {
        resource.resize(resource.len().checked_next_multiple_of(8)?, 0);
        let offset = u32::try_from(resource.len()).ok()?;
        put32(&mut resource, at, offset);
        resource.extend_from_slice(data);
    }
    resource.resize(resource.len().checked_next_multiple_of(8)?, 0);
    let relocations: Vec<_> = data_entries.iter().map(|&(at, _)| at).collect();
    wrap(&resource, &relocations, machine, timestamp)
}

/// Wraps a `.rsrc` payload in a one-section COFF object with ADDR32NB
/// relocations at `relocations` against the section symbol `$R000000`.
/// i386's also has cvtres's `@feat.00` of 0x11, SafeSEH-compatible.
pub(super) fn wrap(
    resource: &[u8],
    relocations: &[usize],
    machine: u16,
    timestamp: u32,
) -> Option<Vec<u8>> {
    let i386 = machine == 0x14c;
    let reloc_table = 60usize.checked_add(resource.len())?;
    let symbols = reloc_table.checked_add(relocations.len() * 10)?;
    let strings = symbols + if i386 { 36 } else { 18 };
    let mut out = vec![0; strings.checked_add(4)?];
    put16(&mut out, 0, machine);
    put16(&mut out, 2, 1);
    put32(&mut out, 4, timestamp);
    put32(&mut out, 8, u32::try_from(symbols).ok()?);
    put32(&mut out, 12, if i386 { 2 } else { 1 });
    out[20..25].copy_from_slice(b".rsrc");
    put32(&mut out, 36, u32::try_from(resource.len()).ok()?);
    put32(&mut out, 40, 60);
    put32(&mut out, 44, u32::try_from(reloc_table).ok()?);
    put16(&mut out, 52, u16::try_from(relocations.len()).ok()?);
    put32(&mut out, 56, 0x4040_0040); // read-only initialized data, eight-byte alignment
    out[60..reloc_table].copy_from_slice(resource);
    for (i, &at) in relocations.iter().enumerate() {
        put32(&mut out, reloc_table + i * 10, u32::try_from(at).ok()?);
        put16(
            &mut out,
            reloc_table + i * 10 + 8,
            // ADDR32NB: ARM64's 2, AMD64's 3, i386's 7 (DIR32NB).
            match machine {
                0xaa64 => 2,
                0x14c => 7,
                _ => 3,
            },
        );
    }
    out[symbols..symbols + 8].copy_from_slice(b"$R000000");
    put16(&mut out, symbols + 12, 1);
    out[symbols + 16] = 3;
    if i386 {
        out[symbols + 18..symbols + 26].copy_from_slice(b"@feat.00");
        put32(&mut out, symbols + 26, 0x11);
        put16(&mut out, symbols + 30, 0xffff); // absolute
        out[symbols + 34] = 3;
    }
    put32(&mut out, strings, 4);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_names_precede_ids_and_keep_case() {
        let ordinary = super::super::manifest_resource(b"abc", 1).unwrap();
        let mut named = ordinary[..44].to_vec();
        let expected: Vec<u16> = "MixedCase_Ω".encode_utf16().collect();
        for ch in expected.iter().copied().chain(Some(0)) {
            named.extend_from_slice(&ch.to_le_bytes());
        }
        named.resize(align4(named.len()).unwrap(), 0);
        named.extend_from_slice(&ordinary[48..64]);
        let header_size = named.len() - 32;
        put32(&mut named, 36, header_size as u32);
        named.extend_from_slice(&ordinary[64..]);
        let bytes = object(&[ordinary, named], 0x8664, 0).unwrap();
        let parsed = bald_coff::CoffObject::parse("resources", &bytes).unwrap();
        let data = parsed.section_data(&parsed.sections[0]);
        let type_dir = (u32_at(data, 20).unwrap() & 0x7fff_ffff) as usize;
        assert_eq!(u16_at(data, type_dir + 12), Some(1));
        assert_eq!(u16_at(data, type_dir + 14), Some(1));
        assert_eq!(u32_at(data, type_dir + 24), Some(1));
        let name = u32_at(data, type_dir + 16).unwrap();
        assert_ne!(name & 0x8000_0000, 0);
        let name = (name & 0x7fff_ffff) as usize;
        let length = u16_at(data, name).unwrap() as usize;
        let actual: Vec<_> = (0..length)
            .map(|i| u16_at(data, name + 2 + i * 2).unwrap())
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(parsed.relocs(0).count(), 2);
    }

    /// `super::object` for unnamed inputs, `None` on a duplicate resource.
    fn object(inputs: &[Vec<u8>], machine: u16, timestamp: u32) -> Option<Vec<u8>> {
        let mut duplicates = Vec::new();
        let object = super::object(
            inputs,
            &[],
            Vec::new(),
            machine,
            timestamp,
            false,
            &mut duplicates,
        );
        object.filter(|_| duplicates.is_empty())
    }

    /// What lld-link 23.1.1 says of each resource two inputs define.
    #[test]
    fn duplicate_resources_are_described_as_lld_link_does() {
        let name = |text: &str| Name::String(text.encode_utf16().collect());
        let resource = |typ, name| Resource {
            typ,
            name,
            language: 1033,
            data: b"x",
            codepage: 0,
        };
        let inputs = || {
            vec![
                resource(Name::Id(16), Name::Id(1)),
                resource(Name::Id(13), Name::Id(2)),
                resource(name("MYTYPE"), name("MYNAME")),
            ]
        };
        let mut duplicates = Vec::new();
        let sources = vec![
            ("t.res".to_owned(), inputs()),
            ("u.res".to_owned(), inputs()),
        ];
        super::object(&[], &[], sources, 0x8664, 0, false, &mut duplicates).unwrap();
        assert_eq!(
            duplicates,
            [
                "duplicate resource: type VERSIONINFO (ID 16)/name ID 1/language 1033, in t.res and in u.res",
                "duplicate resource: type ID 13/name ID 2/language 1033, in t.res and in u.res",
                "duplicate resource: type \"MYTYPE\"/name \"MYNAME\"/language 1033, in t.res and in u.res",
            ]
        );
    }

    #[test]
    fn nondefault_metadata_and_malformed_resources_use_the_converter() {
        let input = super::super::manifest_resource(b"abc", 1).unwrap();
        for at in [32 + 4, 32 + 8, 32 + 12, 32 + 16, 32 + 24, 32 + 28] {
            let mut modified = input.clone();
            modified[at] ^= 1;
            assert!(object(&[modified], 0x8664, 0).is_none());
        }
        let mut truncated = input;
        put32(&mut truncated, 32, u32::MAX);
        assert!(object(&[truncated], 0x8664, 0).is_none());
    }

    #[test]
    fn multiple_types_names_languages_and_odd_payloads_round_trip() {
        let mut input = super::super::manifest_resource(b"abc", 1).unwrap();
        let mut second = super::super::manifest_resource(b"xyz12", 2).unwrap();
        put16(&mut second, 32 + 10, 10);
        input.extend_from_slice(&second[32..]);
        let mut third = super::super::manifest_resource(b"def", 1).unwrap();
        put16(&mut third, 32 + 22, 0x411);
        input.extend_from_slice(&third[32..]);
        for machine in [0x8664, 0xaa64] {
            let bytes = object(&[input.clone()], machine, 42).unwrap();
            let parsed = bald_coff::CoffObject::parse("resources", &bytes).unwrap();
            let data = parsed.section_data(&parsed.sections[0]);
            assert_eq!(u16_at(data, 14), Some(2));
            assert_eq!(u32_at(data, 16), Some(10));
            assert_eq!(u32_at(data, 24), Some(24));
            let mut found = Vec::new();
            for relocation in parsed.relocs(0) {
                let at = relocation.virtual_address as usize;
                let offset = u32_at(data, at).unwrap() as usize;
                let size = u32_at(data, at + 4).unwrap() as usize;
                found.push(data[offset..offset + size].to_vec());
            }
            assert_eq!(found, [b"xyz12".to_vec(), b"abc".to_vec(), b"def".to_vec()]);
        }
        for len in 0..input.len() {
            let _ = object(&[input[..len].to_vec()], 0x8664, 0);
        }
        assert!(object(&[input.clone(), input], 0x8664, 0).is_none());
    }
}
