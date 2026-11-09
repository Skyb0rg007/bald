//! In-process conversion for ordinary resources; unsupported headers use the SDK converter.
//! Wire layouts:
//! https://learn.microsoft.com/en-us/windows/win32/menurc/resourceheader
//! https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-rsrc-section
use std::borrow::Cow;
use std::collections::BTreeMap;

use bald_binary_read::{read_u16_le as u16_at, read_u32_le as u32_at};

// Leaves and directory nodes retain first-input ordinals independently of key order.
type Languages<'a> = BTreeMap<u32, (Cow<'a, [u8]>, u32, usize, String)>;
// Strings precede integer IDs in PE resource directories.
#[derive(Clone)]
pub(super) enum Name {
    String(Vec<u16>),
    GnuString(Vec<u16>),
    Id(u32),
}
impl Name {
    fn gnu(self, gnu: bool) -> Self {
        match self {
            Self::String(chars) if gnu => Self::GnuString(chars),
            other @ (Self::String(_) | Self::GnuString(_) | Self::Id(_)) => other,
        }
    }
    fn named(&self) -> bool {
        !matches!(self, Self::Id(_))
    }
}
impl Ord for Name {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::{Greater, Less};
        match (self, other) {
            (Self::Id(a), Self::Id(b)) => a.cmp(b),
            (Self::Id(_), _) => Greater,
            (_, Self::Id(_)) => Less,
            (Self::String(a), Self::String(b)) => a.cmp(b),
            (Self::GnuString(a), Self::GnuString(b)) => bald_pe_resource_values::strings::compare_names(a, b),
            (Self::String(_), Self::GnuString(_)) => Less,
            (Self::GnuString(_), Self::String(_)) => Greater,
        }
    }
}
impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Name {}
type Names<'a> = BTreeMap<Name, (usize, Languages<'a>)>;

/// One resource: its type, name and language path, payload and code page.
pub(super) struct Resource<'a> {
    pub typ: Name,
    pub name: Name,
    pub language: u32,
    pub data: &'a [u8],
    pub codepage: u32,
}

fn name(bytes: &[u8], at: &mut usize) -> Option<Name> {
    let first = u16_at(bytes, *at)?;
    *at = at.checked_add(2)?;
    if first == 0xffff {
        let id = u16_at(bytes, *at)?;
        *at = at.checked_add(2)?;
        return Some(Name::Id(u32::from(id)));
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
fn describe_id(id: u32, typ: bool) -> String {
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
    match TYPES.get((id as usize).wrapping_sub(1)) {
        Some(&known) if typ && known != "-" => format!("{known} (ID {id})"),
        _ => format!("ID {id}"),
    }
}

/// A resource type or name as lld-link's duplicate diagnostic shows it.
fn describe(name: &Name, typ: bool) -> String {
    match name {
        Name::Id(id) => describe_id(*id, typ),
        Name::String(chars) | Name::GnuString(chars) => {
            format!("\"{}\"", String::from_utf16(chars).unwrap_or_else(|_| "(failed conversion from UTF16)".to_owned()))
        }
    }
}

fn named_entry<'a>(
    out: &mut [u8],
    strings: &mut Vec<(usize, usize, &'a [u16])>,
    at: usize,
    name: &'a Name,
    order: usize,
    offset: usize,
) -> Option<()> {
    let id = match name {
        Name::Id(id) => *id,
        Name::String(chars) | Name::GnuString(chars) => {
            strings.push((order, at, chars));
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
fn entry(out: &mut [u8], at: usize, id: u32, offset: usize, child: bool) -> Option<()> {
    let offset = u32::try_from(offset).ok()?;
    if offset >= 0x8000_0000 {
        return None;
    }
    put32(out, at, id);
    put32(out, at + 4, offset | if child { 0x8000_0000 } else { 0 });
    Some(())
}

/// The resources of a `.res` file, or `None` unless it is one this
/// converter handles. Resource version and characteristics are discarded,
/// like lld-link's resource directory writer.
fn res_resources(bytes: &[u8]) -> Option<Vec<Resource<'_>>> {
    // The canonical null resource header distinguishes .res from COFF.
    if bytes.get(..32)?
        != [0, 0, 0, 0, 32, 0, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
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
        if pos.checked_add(16)? != header.len() {
            return None;
        }
        let language = u32::from(u16_at(header, pos + 6)?);
        let end = start.checked_add(size)?;
        let data = bytes.get(start..end)?;
        resources.push(Resource { typ, name, language, data, codepage: 0 });
        at = align4(end)?;
        if at > bytes.len() && end != bytes.len() {
            return None;
        }
    }
    Some(resources)
}

/// Each repeated resource key keeps its first definition and adds a
/// description, naming both inputs as lld-link does, to `duplicates`.
/// The `.res` `inputs` precede `precompiled` COFF trees, as lld-link merges them.
pub(super) fn object<'a>(
    inputs: &'a [Vec<u8>],
    names: &[std::path::PathBuf],
    precompiled: Vec<(String, Vec<Resource<'a>>)>,
    machine: u16,
    timestamp: u32,
    (mingw, gnu): (bool, bool),
    duplicates: &mut Vec<String>,
) -> Option<Vec<u8>> {
    // Direct .res conversion stays cvtres-compatible; GNU folding belongs to object merges.
    let gnu_names = gnu && !precompiled.is_empty();
    // lld's convertResToCOFF parses the `.res` files before the objects.
    let mut sources = Vec::with_capacity(inputs.len() + precompiled.len());
    for (input, bytes) in inputs.iter().enumerate() {
        let name = names.get(input).map_or_else(String::new, |path| path.display().to_string());
        sources.push((name, res_resources(bytes)?));
    }
    sources.extend(precompiled);
    let mut types: BTreeMap<Name, (usize, Names<'_>)> = BTreeMap::new();
    let manifest = |r: &Resource<'_>| r.typ == Name::Id(24) && r.name == Name::Id(1);
    let nondefault = gnu && sources.iter().any(|(_, rs)| rs.iter().any(|r| manifest(r) && r.language != 0));
    let mut order = 0;
    for (source, resources) in sources {
        let drop_default = nondefault && !resources.iter().any(|r| manifest(r) && r.language != 0);
        for resource in resources {
            let ordinal = order;
            order += 1;
            let key = format!(
                "type {}/name {}/language {}",
                describe(&resource.typ, true),
                describe(&resource.name, false),
                resource.language
            );
            // GNU ld and lld's MinGW mode drop a repeated default manifest.
            let default_manifest = (gnu || mingw)
                && resource.typ == Name::Id(24)
                && resource.name == Name::Id(1)
                && resource.language == 0;
            if default_manifest && drop_default {
                continue;
            }
            let string_table = gnu && resource.typ == Name::Id(6);
            let (_, names) = types.entry(resource.typ.gnu(gnu_names)).or_insert_with(|| (ordinal * 2, BTreeMap::new()));
            let (_, languages) =
                names.entry(resource.name.gnu(gnu_names)).or_insert_with(|| (ordinal * 2 + 1, BTreeMap::new()));
            match languages.entry(resource.language) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((Cow::Borrowed(resource.data), resource.codepage, ordinal, source.clone()));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if default_manifest {
                        continue;
                    }
                    if string_table
                        && let Some(merged) =
                            bald_pe_resource_values::strings::merge_strings(&slot.get().0, resource.data)
                    {
                        slot.get_mut().0 = Cow::Owned(merged);
                    } else {
                        duplicates.push(format!("duplicate resource: {key}, in {} and in {source}", slot.get().3,));
                    }
                }
            }
        }
    }
    // lld's MinGW cleanUpManifests: CREATEPROCESS_MANIFEST_RESOURCE_ID (1)
    // loses its language-0 default beside another, and may then hold one.
    if mingw
        && let Some(languages) = types
            .get_mut(&Name::Id(24))
            .and_then(|(_, names)| names.get_mut(&Name::Id(1)))
            .map(|(_, languages)| languages)
    {
        if languages.len() > 1 {
            languages.remove(&0);
        }
        if let (Some((&first, _)), Some((&last, _))) = (languages.first_key_value(), languages.last_key_value())
            && first != last
        {
            let owner = |language| languages[&language].3.clone();
            duplicates.push(format!(
                "duplicate non-default manifests with languages {first} in {} and {last} in {}",
                owner(first),
                owner(last)
            ));
        }
    }
    if types.is_empty() {
        return None;
    }
    let mut resource = Vec::new();
    let root = directory(&mut resource, types.len(), types.keys().filter(|k| k.named()).count())?;
    let mut strings = Vec::new();
    let mut leaves = Vec::new();
    let mut type_dirs = Vec::with_capacity(types.len());
    for (ti, (typ, (type_order, names))) in types.iter().enumerate() {
        let type_dir = directory(&mut resource, names.len(), names.keys().filter(|k| k.named()).count())?;
        named_entry(&mut resource, &mut strings, root + 16 + ti * 8, typ, *type_order, type_dir)?;
        if gnu {
            for (ni, (name, (name_order, languages))) in names.iter().enumerate() {
                let name_dir = directory(&mut resource, languages.len(), 0)?;
                named_entry(&mut resource, &mut strings, type_dir + 16 + ni * 8, name, *name_order, name_dir)?;
                for (li, (&language, (data, codepage, ordinal, _))) in languages.iter().enumerate() {
                    leaves.push((name_dir + 16 + li * 8, language, data.as_ref(), *codepage, *ordinal));
                }
            }
        } else {
            type_dirs.push((type_dir, names));
        }
    }
    for (type_dir, names) in type_dirs {
        for (ni, (name, (name_order, languages))) in names.iter().enumerate() {
            let name_dir = directory(&mut resource, languages.len(), 0)?;
            named_entry(&mut resource, &mut strings, type_dir + 16 + ni * 8, name, *name_order, name_dir)?;
            for (li, (&language, (data, codepage, ordinal, _))) in languages.iter().enumerate() {
                leaves.push((name_dir + 16 + li * 8, language, data.as_ref(), *codepage, *ordinal));
            }
        }
    }
    if !gnu {
        strings.sort_by_key(|&(order, _, _)| order);
    }
    let append_strings = |resource: &mut Vec<u8>| -> Option<()> {
        for &(_, at, chars) in &strings {
            let offset = u32::try_from(resource.len()).ok()?;
            if offset >= 0x8000_0000 {
                return None;
            }
            put32(resource, at, offset | 0x8000_0000);
            resource.extend_from_slice(&u16::try_from(chars.len()).ok()?.to_le_bytes());
            for ch in chars {
                resource.extend_from_slice(&ch.to_le_bytes());
            }
        }
        Some(())
    };
    resource.resize(align4(resource.len())?, 0);
    let mut data_entries = Vec::with_capacity(leaves.len());
    for (at, language, data, codepage, ordinal) in leaves {
        let offset = resource.len();
        resource.resize(offset.checked_add(16)?, 0);
        entry(&mut resource, at, language, offset, false)?;
        put32(&mut resource, offset + 4, u32::try_from(data.len()).ok()?);
        // GNU ld keeps each leaf's code page; lld's writer stores zero.
        put32(&mut resource, offset + 8, if gnu { codepage } else { 0 });
        data_entries.push((offset, data, ordinal));
    }
    // LLD and GNU ld store name strings after every data entry.
    append_strings(&mut resource)?;
    // LLD's separate .rsrc$02 contribution begins at sixteen-byte alignment.
    if !gnu {
        resource.resize(resource.len().checked_next_multiple_of(16)?, 0);
    }
    let relocations: Vec<_> = data_entries.iter().map(|&(at, _, _)| at).collect();
    if !gnu {
        data_entries.sort_by_key(|&(_, _, order)| order);
    }
    // Each resource's data is eight-byte padded.
    for &(at, data, _) in &data_entries {
        resource.resize(resource.len().checked_next_multiple_of(8)?, 0);
        let offset = u32::try_from(resource.len()).ok()?;
        put32(&mut resource, at, offset);
        resource.extend_from_slice(data);
    }
    resource.resize(resource.len().checked_next_multiple_of(8)?, 0);
    bald_pe_resource_values::object::wrap(&resource, &relocations, machine, timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lld_named_resource_places_data_entries_before_strings() {
        let name = |text: &str| Name::String(text.encode_utf16().collect());
        let input = Resource { typ: name("CUSTOM"), name: name("AAA"), language: 1033, data: b"hello", codepage: 0 };
        let bytes =
            super::object(&[], &[], vec![(String::new(), vec![input])], 0x8664, 0, (false, false), &mut Vec::new())
                .unwrap();
        let object = bald_coff::CoffObject::parse("resources", &bytes).unwrap();
        let data = object.section_data(&object.sections[0]);
        assert_eq!(u32_at(data, 16), Some(0x8000_0058));
        assert_eq!(u32_at(data, 40), Some(0x8000_0066));
        assert_eq!(u32_at(data, 68), Some(0x48));
        assert_eq!(u32_at(data, 72), Some(0x70));
        assert_eq!(&data[0x70..0x75], b"hello");
    }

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
        let actual: Vec<_> = (0..length).map(|i| u16_at(data, name + 2 + i * 2).unwrap()).collect();
        assert_eq!(actual, expected);
        assert_eq!(parsed.relocs(0).count(), 2);
    }

    /// `super::object` for unnamed inputs, `None` on a duplicate resource.
    fn object(inputs: &[Vec<u8>], machine: u16, timestamp: u32) -> Option<Vec<u8>> {
        let mut duplicates = Vec::new();
        let object = super::object(inputs, &[], Vec::new(), machine, timestamp, (false, false), &mut duplicates);
        object.filter(|_| duplicates.is_empty())
    }

    /// What lld-link 23.1.1 says of each resource two inputs define.
    #[test]
    fn duplicate_resources_are_described_as_lld_link_does() {
        let name = |text: &str| Name::String(text.encode_utf16().collect());
        let resource = |typ, name| Resource { typ, name, language: 1033, data: b"x", codepage: 0 };
        let inputs = || {
            vec![
                resource(Name::Id(16), Name::Id(1)),
                resource(Name::Id(13), Name::Id(2)),
                resource(name("MYTYPE"), name("MYNAME")),
            ]
        };
        let mut duplicates = Vec::new();
        let sources = vec![("t.res".to_owned(), inputs()), ("u.res".to_owned(), inputs())];
        super::object(&[], &[], sources, 0x8664, 0, (false, false), &mut duplicates).unwrap();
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
    fn ignored_version_metadata_is_accepted_but_malformed_resources_use_the_converter() {
        let input = super::super::manifest_resource(b"abc", 1).unwrap();
        for at in [32 + 4, 32 + 8, 32 + 12] {
            let mut modified = input.clone();
            modified[at] ^= 1;
            assert!(object(&[modified], 0x8664, 0).is_none());
        }
        for at in [32 + 16, 32 + 24, 32 + 28] {
            let mut modified = input.clone();
            modified[at] ^= 1;
            assert!(object(&[modified], 0x8664, 0).is_some());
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
