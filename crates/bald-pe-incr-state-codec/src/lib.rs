//! Checked variable-width PE state records shared by full and native links.
#![forbid(unsafe_code)]
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
pub fn put_indexes<'a>(
    out: &mut Vec<u8>,
    indexes: impl ExactSizeIterator<Item = &'a bald_pe_write_plan::ArchiveIndex>,
) {
    put(out, indexes.len());
    for (path, rest, index) in indexes {
        blob(out, path.as_bytes());
        out.extend_from_slice(rest);
        put(out, index.len());
        for &(member, digest) in index {
            out.extend_from_slice(&member.to_le_bytes());
            out.extend_from_slice(&digest.to_le_bytes());
        }
    }
}

pub fn read_indexes(c: &mut Cursor<'_>) -> Option<Vec<bald_pe_write_plan::ArchiveIndex>> {
    c.list(32, |c| {
        let path = c.string()?;
        let rest = c.array::<16>()?;
        let index = c.list(16, |c| Some((c.word()?, c.word()?)))?;
        Some((path, rest, index))
    })
}

pub fn put_importable(out: &mut Vec<u8>, importable: &bald_pe_write_plan::Importable) {
    put(out, importable.specs.len());
    for spec in &importable.specs {
        blob(out, spec.dll.as_slice());
        put(out, usize::from(spec.name.is_some()));
        blob(
            out,
            spec.name.as_ref().map_or(b"".as_slice(), |s| s.as_slice()),
        );
        put(out, usize::from(spec.hint));
        blob(out, spec.library.as_bytes());
    }
    put(out, importable.names.len());
    for &(key, spec) in &importable.names {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&spec.to_le_bytes());
    }
}

pub fn read_importable(c: &mut Cursor<'_>) -> Option<bald_pe_write_plan::Importable> {
    let specs = c.list(40, |c| {
        let dll = c.blob()?.into();
        let named = c.flag()?;
        let name = c.blob()?.into();
        let hint = u16::try_from(c.num()?).ok()?;
        let library = c.string()?;
        Some(bald_pe_write_plan::ImportSpec {
            dll,
            name: named.then_some(name),
            hint,
            library,
        })
    })?;
    let names = c.list(20, |c| {
        let key = u128::from_le_bytes(c.array::<16>()?);
        let spec = u32::from_le_bytes(c.array::<4>()?);
        if (spec >> 1) as usize >= specs.len() {
            return None;
        }
        Some((key, spec))
    })?;
    Some(bald_pe_write_plan::Importable { specs, names })
}

/// Optional authenticated root; zero denotes unavailable binding facts.
pub fn put_binding_root(out: &mut Vec<u8>, root: [u8; 16]) {
    out.push(u8::from(root != [0; 16]));
    if root != [0; 16] {
        out.extend_from_slice(&root);
    }
}
pub fn read_binding_root(c: &mut Cursor<'_>) -> Option<[u8; 16]> {
    match c.take(1)?[0] {
        0 => Some([0; 16]),
        1 => {
            let root = c.array()?;
            (root != [0; 16]).then_some(root)
        }
        _ => None,
    }
}
