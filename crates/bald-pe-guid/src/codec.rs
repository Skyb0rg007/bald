//! Canonical seven-field selected import records and optional current overrides.
use bald_cache_codec::{Cursor, write_blob, write_usize};
use bald_coff_archive::ShortImport;
pub fn fields(imports: &[ShortImport]) -> Vec<Vec<u8>> {
    imports
        .iter()
        .flat_map(|i| {
            [
                i.machine.to_le_bytes().to_vec(),
                i.dll.as_slice().to_vec(),
                i.name.as_slice().to_vec(),
                i.import_name.as_slice().to_vec(),
                i.import_type.to_le_bytes().to_vec(),
                i.name_type.to_le_bytes().to_vec(),
                i.ordinal_or_hint.to_le_bytes().to_vec(),
            ]
        })
        .collect()
}
pub fn write(out: &mut Vec<u8>, imports: Option<&[Vec<u8>]>) {
    write_usize(out, imports.map_or(0, |i| i.len() + 1));
    for field in imports.into_iter().flatten() {
        write_blob(out, field);
    }
}
pub fn read(cursor: &mut Cursor<'_>) -> Option<Option<Vec<Vec<u8>>>> {
    let records = match cursor.num()? {
        0 => return Some(None),
        n => n.checked_sub(1)?,
    };
    if !records.is_multiple_of(7) || records > cursor.remaining_len() {
        return None;
    }
    Some(Some(
        (0..records)
            .map(|_| Some(cursor.blob()?.to_vec()))
            .collect::<Option<_>>()?,
    ))
}
pub fn write_current(out: &mut Vec<u8>, updated: bool, imports: Option<&[Vec<u8>]>) {
    out.push(u8::from(updated));
    if updated {
        write(out, imports);
    }
}
pub fn read_current(cursor: &mut Cursor<'_>, imports: &mut Option<Vec<Vec<u8>>>) -> Option<bool> {
    match cursor.array::<1>()?[0] {
        0 => Some(false),
        1 => {
            *imports = read(cursor)?;
            Some(true)
        }
        _ => None,
    }
}
