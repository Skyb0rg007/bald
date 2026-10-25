//! A patch's edits of what a PDB records for the linker itself: the
//! `* Linker *` module's `S_SECTION` and `S_COFFGROUP` records and its
//! contributions, and the `Import:<dll>` modules of import thunks.
mod groups;
use std::borrow::Cow;
pub mod modules;
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{u16_at, u32_at};
use bald_pdb_model::{CoffGroup, Contribution, ImportThunk, put32};

/// An import thunk a patch added, with its DLL's module names.
#[derive(Clone, Debug)]
pub struct NewThunk {
    pub dll: String,
    pub library: String,
    pub thunk: ImportThunk,
    /// Its output section's characteristics.
    pub characteristics: u32,
}

/// What a re-placing patch changed of the linker's records.
#[derive(Clone, Debug, Default)]
pub struct LinkerEdits {
    pub machine: u16,
    /// Linker contributions the image no longer has, and new ones (their
    /// module is set where they are written).
    pub removed: Vec<Contribution>,
    pub added: Vec<Contribution>,
    /// Spans the groups now cover too, or new groups.
    pub groups: Vec<CoffGroup>,
    pub thunks: Vec<NewThunk>,
}

impl LinkerEdits {
    pub fn is_empty(&self) -> bool {
        self.removed.is_empty()
            && self.added.is_empty()
            && self.groups.is_empty()
            && self.thunks.is_empty()
    }
}

const S_SECTION: u16 = 0x1136;
const S_COFFGROUP: u16 = 0x1137;

/// A module stream's symbol records, after its signature.
fn records(stream: &[u8], symbols_size: usize) -> Result<Vec<&[u8]>> {
    let symbols = stream
        .get(4..symbols_size)
        .context("truncated linker module")?;
    let mut out = Vec::new();
    let mut at = 0;
    while at < symbols.len() {
        let len = usize::from(u16_at(symbols, at)?) + 2;
        ensure!(len >= 4, "invalid linker symbol");
        out.push(
            symbols
                .get(at..at + len)
                .context("truncated linker symbol")?,
        );
        at += len;
    }
    Ok(out)
}

fn kind(record: &[u8]) -> u16 {
    u16::from_le_bytes([record[2], record[3]])
}

/// A group record's (section, name, characteristics, offset, size).
fn group_of(record: &[u8]) -> Result<(u16, &[u8], u32, u32, u32)> {
    ensure!(record.len() >= 19, "truncated S_COFFGROUP");
    let name = &record[18..];
    let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
    Ok((
        u16_at(record, 16)?,
        name,
        u32_at(record, 8)?,
        u32_at(record, 12)?,
        u32_at(record, 4)?,
    ))
}

/// The linker module stream with its `S_SECTION` records taken from
/// `headers` (the image's new section table, if it changed: those of
/// sections it no longer has go, with their groups), its groups following
/// `sizes`, the (section, offset, old size, new size) of contributions an
/// in-place patch resized, and grown or added by `groups`; and its new
/// symbol size. `None` when nothing changed.
pub fn linker_stream(
    stream: &[u8],
    symbols_size: usize,
    headers: Option<bald_pdb_incremental_edits::sections::Sections<'_>>,
    sizes: &[(u16, u32, u32, u32)],
    groups: &[CoffGroup],
) -> Result<Option<(Vec<u8>, u32)>> {
    let old = records(stream, symbols_size)?;
    let mut new: Vec<Cow<'_, [u8]>> = Vec::with_capacity(old.len() + groups.len());
    // Dense updates will mutate most groups. Copy those during the sequential
    // scan instead of allocating while probing the merge index.
    let dense_groups = groups.len() > old.len() / 2;
    let mut seen = 0;
    for record in &old {
        match kind(record) {
            S_SECTION if headers.is_some() => {
                let headers = headers.unwrap().headers;
                let number = usize::from(u16_at(record, 4)?);
                ensure!(
                    number == seen + 1 && record.len() >= 20,
                    "unexpected S_SECTION"
                );
                seen = number;
                let Some(header) = headers.get((number - 1) * 40..number * 40) else {
                    continue;
                };
                let mut record = record.to_vec();
                // Its RVA, length and characteristics.
                for (to, from) in [(8, 12), (12, 8), (16, 36)] {
                    record[to..to + 4].copy_from_slice(&header[from..from + 4]);
                }
                new.push(Cow::Owned(record));
            }
            S_COFFGROUP => {
                let (section, _, _, offset, size) = group_of(record)?;
                if headers.is_some_and(|h| usize::from(section) > h.headers.len() / 40) {
                    continue;
                }
                let mut end = offset + size;
                for &(at_section, at, old, resized) in sizes {
                    if at_section == section && offset <= at && end == at + old {
                        end = at + resized;
                    }
                }
                if end - offset == size && !dense_groups {
                    new.push(Cow::Borrowed(*record));
                } else {
                    let mut record = record.to_vec();
                    put32(&mut record, 4, end - offset);
                    new.push(Cow::Owned(record));
                }
            }
            _ => new.push(Cow::Borrowed(*record)),
        }
    }
    if let Some(headers) = headers {
        new.extend(
            bald_pdb_incremental_edits::sections::added_sections(headers, seen)?
                .into_iter()
                .map(Cow::Owned),
        );
    }
    groups::merge(&mut new, groups)?;
    if new == old {
        return Ok(None);
    }
    let capacity =
        4 + new.iter().map(|record| record.len()).sum::<usize>() + stream.len() - symbols_size;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&stream[..4]);
    for record in &new {
        out.extend_from_slice(record);
    }
    let size = u32::try_from(out.len())?;
    out.extend_from_slice(&stream[symbols_size..]);
    Ok(Some((out, size)))
}

/// `thunks`' records of an `Import:<dll>` module, placed at `base` in its
/// stream: each thunk's scope names its end there.
fn thunk_records(machine: u16, dll: &str, thunks: &[ImportThunk], base: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for thunk in thunks {
        let start = out.len();
        bald_pdb_linker::thunk_symbols(&mut out, machine, dll, thunk)?;
        let mut at = start;
        let mut scope = None;
        while at < out.len() {
            let len = usize::from(u16_at(&out, at)?) + 2;
            match kind(&out[at..]) {
                0x1102 => scope = Some(at),
                0x0006 => {
                    let opener = scope.take().context("unbalanced thunk scope")?;
                    put32(&mut out, opener + 8, u32::try_from(base + at)?);
                }
                _ => {}
            }
            at += len;
        }
    }
    Ok(out)
}

/// An `Import:<dll>` module stream with `thunks` appended, and its new
/// symbol size.
pub fn append_thunks(
    stream: &[u8],
    symbols_size: usize,
    machine: u16,
    dll: &str,
    thunks: &[ImportThunk],
) -> Result<(Vec<u8>, u32)> {
    let records = thunk_records(machine, dll, thunks, symbols_size)?;
    let mut out = stream
        .get(..symbols_size)
        .context("truncated import module")?
        .to_vec();
    out.extend_from_slice(&records);
    let size = u32::try_from(out.len())?;
    out.extend_from_slice(&stream[symbols_size..]);
    Ok((out, size))
}

/// A new `Import:<dll>` module stream for `thunks`, and its symbol size.
pub fn import_stream(machine: u16, dll: &str, thunks: &[ImportThunk]) -> Result<(Vec<u8>, u32)> {
    append_thunks(&[4, 0, 0, 0, 0, 0, 0, 0], 4, machine, dll, thunks)
}

/// Each DBI module's name and stream.
pub fn modules(dbi: &[u8]) -> Result<Vec<(String, u16)>> {
    let count = bald_pdb_incremental_edits::edits::module_count(dbi)?;
    let mut out = Vec::with_capacity(count);
    let mut at = 64;
    for _ in 0..count {
        let end = bald_codeview_types::cstring_end(dbi, at + 64)?;
        let name = String::from_utf8_lossy(&dbi[at + 64..end - 1]).into_owned();
        out.push((name, u16_at(dbi, at + 34)?));
        let object = bald_codeview_types::cstring_end(dbi, end)?;
        at = (object + 3) & !3;
    }
    Ok(out)
}

/// Whether module `i` of `modules` is an import thunks' one: `Import:<dll>`,
/// or the stream-less `<dll>` before it.
pub fn is_import(modules: &[(String, u16)], i: usize) -> bool {
    let (name, stream) = &modules[i];
    name.starts_with("Import:")
        || (*stream == u16::MAX
            && modules
                .get(i + 1)
                .is_some_and(|next| next.0.strip_prefix("Import:") == Some(name.as_str())))
}

/// The DBI indices of the object modules: all but import thunks' and a
/// last `* Linker *`, in order.
pub fn object_modules(dbi: &[u8]) -> Result<Vec<usize>> {
    let modules = modules(dbi)?;
    let linker = modules
        .last()
        .is_some_and(|(name, _)| name == bald_pdb_linker::NAME);
    let end = modules.len() - usize::from(linker);
    Ok((0..end).filter(|&i| !is_import(&modules, i)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_pdb_model::{begin_symbol_record, finish_symbol_record, push16};

    #[test]
    fn linker_stream_appends_resolved_long_section_names() {
        let mut headers = [0u8; 80];
        headers[..5].copy_from_slice(b".text");
        headers[40..42].copy_from_slice(b"/4");
        let names = [(2, b".new_long_output_name".as_slice())];
        let (old, size) = stream(&[section(1)]);
        let (new, size) = linker_stream(
            &old,
            size,
            Some(bald_pdb_incremental_edits::sections::Sections {
                headers: &headers,
                names: &names,
            }),
            &[],
            &[],
        )
        .unwrap()
        .unwrap();
        let records = records(&new, size as usize).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(u16_at(records[1], 4).unwrap(), 2);
        assert_eq!(&records[1][20..20 + names[0].1.len()], names[0].1);
    }

    fn section(number: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let record = begin_symbol_record(&mut out, S_SECTION);
        push16(&mut out, number);
        out.extend_from_slice(&[12, 0]);
        for value in [0x1000 * u32::from(number), 0x100, 0x6000_0020] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(b".x\0");
        finish_symbol_record(&mut out, record).unwrap();
        out
    }

    fn group(section: u16, name: &[u8], offset: u32, size: u32) -> CoffGroup {
        CoffGroup {
            name: name.to_vec(),
            section,
            offset,
            size,
            characteristics: 0x6000_0020,
        }
    }

    fn stream(records: &[Vec<u8>]) -> (Vec<u8>, usize) {
        let mut out = vec![4, 0, 0, 0];
        for record in records {
            out.extend_from_slice(record);
        }
        let size = out.len();
        out.extend_from_slice(&[0; 4]);
        (out, size)
    }

    fn groups_of(stream: &[u8], size: usize) -> Vec<(u16, Vec<u8>, u32, u32)> {
        records(stream, size)
            .unwrap()
            .iter()
            .filter(|r| kind(r) == S_COFFGROUP)
            .map(|r| {
                let (section, name, _, offset, size) = group_of(r).unwrap();
                (section, name.to_vec(), offset, size)
            })
            .collect()
    }

    #[test]
    fn groups_follow_resized_contributions_and_merge_new_spans() {
        let mut text = Vec::new();
        bald_pdb_linker::group_record(&mut text, &group(1, b".text", 0, 0x40)).unwrap();
        let (old, size) = stream(&[section(1), text, section(2)]);
        // The last section of `.text` grows from 0x10 to 0x18 bytes.
        let (new, new_size) = linker_stream(&old, size, None, &[(1, 0x30, 0x10, 0x18)], &[])
            .unwrap()
            .unwrap();
        assert_eq!(
            groups_of(&new, new_size as usize),
            [(1, b".text".to_vec(), 0, 0x48)]
        );
        // One in the middle changes nothing.
        assert!(
            linker_stream(&old, size, None, &[(1, 0x10, 0x10, 0x18)], &[])
                .unwrap()
                .is_none()
        );
        let (new, new_size) = linker_stream(
            &old,
            size,
            None,
            &[],
            &[
                group(1, b".text", 0x80, 8),
                group(1, b".text$a", 0, 4),
                group(2, b".b", 8, 8),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            groups_of(&new, new_size as usize),
            [
                (1, b".text".to_vec(), 0, 0x88),
                (1, b".text$a".to_vec(), 0, 4),
                (2, b".b".to_vec(), 8, 8)
            ]
        );
        assert!(new.ends_with(&[0; 4]));
    }

    #[test]
    fn appended_thunks_close_their_scopes_where_they_land() {
        let thunk = ImportThunk {
            name: "F".into(),
            section: 1,
            offset: 0x10,
            size: 6,
        };
        let (first, size) = import_stream(0x8664, "a.dll", std::slice::from_ref(&thunk)).unwrap();
        let (both, size) = append_thunks(&first, size as usize, 0x8664, "a.dll", &[thunk]).unwrap();
        let mut at = 4;
        let mut ends = Vec::new();
        while at < size as usize {
            let len = usize::from(u16_at(&both, at).unwrap()) + 2;
            match kind(&both[at..]) {
                0x1102 => ends.push(u32_at(&both, at + 8).unwrap() as usize),
                0x0006 => assert_eq!(ends.last(), Some(&at)),
                _ => {}
            }
            at += len;
        }
        assert_eq!(ends.len(), 2);
    }
}
