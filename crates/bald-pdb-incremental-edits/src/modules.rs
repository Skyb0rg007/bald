//! Edits that add modules to a PDB: their DBI module records, their source
//! files in the DBI file-info substream, and new strings in `/names`.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{u16_at, u32_at};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::{hash_string_v1, push16, push32};
use rustc_hash::FxHashMap;
use std::borrow::Cow;

/// `/names` with the `wanted` strings it lacks added, its hash rebuilt as
/// Bald's writer builds it; `None` if it has them all.
pub fn extend_names<'a>(
    stream: &[u8],
    wanted: impl IntoIterator<Item = &'a str>,
) -> Result<Option<Vec<u8>>> {
    ensure!(
        u32_at(stream, 0)? == 0xeffe_effe && u32_at(stream, 4)? == 1,
        "unsupported names stream"
    );
    let len = u32_at(stream, 8)? as usize;
    let original = stream.get(12..12 + len).context("truncated names")?;
    let mut buffer = Cow::Borrowed(original);
    let mut ids: FxHashMap<&[u8], u32> = FxHashMap::default();
    let mut at = 1;
    while at < original.len() {
        let end = at
            + original[at..]
                .iter()
                .position(|&b| b == 0)
                .context("unterminated name")?;
        ids.entry(&original[at..end]).or_insert(at as u32);
        at = end + 1;
    }
    let mut added = false;
    for name in wanted {
        if name.is_empty() || ids.contains_key(name.as_bytes()) {
            continue;
        }
        let id = u32::try_from(buffer.len())
            .map_err(|e| int_context(e, "PDB name table exceeds 4 GiB"))?;
        ids.insert(name.as_bytes(), id);
        let bytes = buffer.to_mut();
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        added = true;
    }
    if !added {
        return Ok(None);
    }
    let capacity = (ids.len() * 2).max(1).next_power_of_two();
    let mut buckets = vec![0u32; capacity];
    for (name, &id) in &ids {
        let mut i = hash_string_v1(name) as usize & (capacity - 1);
        while buckets[i] != 0 {
            i = (i + 1) & (capacity - 1);
        }
        buckets[i] = id;
    }
    let mut out = Vec::new();
    push32(&mut out, 0xeffe_effe);
    push32(&mut out, 1);
    push32(&mut out, u32::try_from(buffer.len())?);
    out.extend_from_slice(&buffer);
    push32(&mut out, u32::try_from(capacity)?);
    for bucket in buckets {
        push32(&mut out, bucket);
    }
    push32(&mut out, u32::try_from(ids.len() + 1)?);
    Ok(Some(out))
}

/// Append DBI module records for new modules: (module and object names,
/// module stream, source-file count), before a trailing `* Linker *`
/// module. Their first contribution and sizes come later.
pub fn add_modules(dbi: &mut Vec<u8>, new: &[((&str, &str), u16, u16)]) -> Result<()> {
    let module_end = if crate::edits::has_linker_module(dbi)? {
        let count = crate::edits::module_count(dbi)?;
        crate::edits::module_record(dbi, count - 1)?
    } else {
        64 + u32_at(dbi, 24)? as usize
    };
    let mut records = Vec::new();
    for &((module, object), stream, sources) in new {
        let at = records.len();
        records.resize(at + 64, 0);
        records[at + 34..at + 36].copy_from_slice(&stream.to_le_bytes());
        // A module stream of just its CodeView signature.
        records[at + 36..at + 40].copy_from_slice(&4u32.to_le_bytes());
        records[at + 48..at + 50].copy_from_slice(&sources.to_le_bytes());
        for name in [module, object] {
            records.extend_from_slice(name.as_bytes());
            records.push(0);
        }
        records.resize(records.len().next_multiple_of(4), 0);
    }
    dbi.splice(module_end..module_end, records.iter().copied());
    let size = u32_at(dbi, 24)? + u32::try_from(records.len())?;
    dbi[24..28].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

type FileNames = hashbrown::HashMap<Vec<u8>, u32, rustc_hash::FxBuildHasher>;

/// The DBI file-info substream, read for editing: its place in the
/// stream, each module's file count and the files' name offsets, and the
/// names buffer with each name's offset.
struct FileInfo {
    start: usize,
    len: usize,
    counts: Vec<u16>,
    offsets: Vec<u32>,
    buffer: Vec<u8>,
    ids: FileNames,
}

impl FileInfo {
    fn read(dbi: &[u8]) -> Result<Self> {
        let start =
            64 + u32_at(dbi, 24)? as usize + u32_at(dbi, 28)? as usize + u32_at(dbi, 32)? as usize;
        let len = u32_at(dbi, 36)? as usize;
        let info = dbi
            .get(start..start + len)
            .context("truncated DBI file info")?;
        let modules = usize::from(u16_at(info, 0)?);
        let counts: Vec<u16> = (0..modules)
            .map(|i| u16_at(info, 4 + modules * 2 + i * 2))
            .collect::<Result<_>>()?;
        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
        let offsets_at = 4 + modules * 4;
        let offsets: Vec<u32> = (0..total)
            .map(|i| u32_at(info, offsets_at + i * 4))
            .collect::<Result<_>>()?;
        let names_at = offsets_at + total * 4;
        let names = info.get(names_at..).context("truncated DBI file names")?;
        // The names buffer ends after its last name; padding follows.
        let mut buffer_len = 0;
        let mut ids = FileNames::default();
        for &offset in &offsets {
            let at = offset as usize;
            let end = at
                + names
                    .get(at..)
                    .and_then(|n| n.iter().position(|&b| b == 0))
                    .context("bad file name")?;
            index_file_name(&mut ids, &names[at..end], offset);
            buffer_len = buffer_len.max(end + 1);
        }
        Ok(Self {
            start,
            len,
            counts,
            offsets,
            buffer: names[..buffer_len].to_vec(),
            ids,
        })
    }

    /// `source`'s name offset, its name added if new.
    fn name(&mut self, source: &str) -> Result<u32> {
        if let Some(&offset) = self.ids.get(source.as_bytes()) {
            return Ok(offset);
        }
        let offset = u32::try_from(self.buffer.len())?;
        self.ids.insert(source.as_bytes().to_vec(), offset);
        self.buffer.extend_from_slice(source.as_bytes());
        self.buffer.push(0);
        Ok(offset)
    }

    fn write(self, dbi: &mut Vec<u8>) -> Result<()> {
        let mut out = Vec::new();
        push16(
            &mut out,
            u16::try_from(self.counts.len())
                .map_err(|e| int_context(e, "PDB module count exceeds u16"))?,
        );
        push16(&mut out, self.ids.len().min(usize::from(u16::MAX)) as u16);
        for index in 0..self.counts.len() {
            push16(&mut out, index as u16);
        }
        for count in self.counts {
            push16(&mut out, count);
        }
        for offset in self.offsets {
            push32(&mut out, offset);
        }
        out.extend_from_slice(&self.buffer);
        out.resize(out.len().next_multiple_of(4), 0);
        let new_len = u32::try_from(out.len())?;
        dbi.splice(self.start..self.start + self.len, out);
        dbi[36..40].copy_from_slice(&new_len.to_le_bytes());
        Ok(())
    }
}

// Isolate hashing so its length arithmetic stays out of the NUL-scanning loop.
#[inline(never)]
fn index_file_name(ids: &mut FileNames, name: &[u8], offset: u32) {
    ids.entry_ref(name)
        .and_modify(|old| *old = offset)
        .or_insert(offset);
}

/// Append new modules' source files to the DBI file-info substream, the
/// last module staying last when `before_last` (`* Linker *`, which has
/// none).
pub fn add_file_info(dbi: &mut Vec<u8>, sources: &[&[String]], before_last: bool) -> Result<()> {
    let mut info = FileInfo::read(dbi)?;
    let last = before_last.then(|| info.counts.pop()).flatten();
    for module in sources {
        info.counts.push(
            u16::try_from(module.len()).map_err(|e| int_context(e, "too many source files"))?,
        );
        for source in module.iter() {
            let offset = info.name(source)?;
            info.offsets.push(offset);
        }
    }
    info.counts.extend(last);
    info.write(dbi)
}

/// Give the DBI's modules `changed` (index and source files), whose
/// sources a re-placing patch may change, those files in the file-info
/// substream and their module records. Nothing is written when each
/// module's files are as they were.
pub fn replace_file_info(dbi: &mut Vec<u8>, changed: &[(usize, &[String])]) -> Result<()> {
    // Most patches keep every module's files: compare them in place.
    let start =
        64 + u32_at(dbi, 24)? as usize + u32_at(dbi, 28)? as usize + u32_at(dbi, 32)? as usize;
    let info = dbi
        .get(start..start + u32_at(dbi, 36)? as usize)
        .context("truncated DBI file info")?;
    let modules = usize::from(u16_at(info, 0)?);
    let mut firsts = Vec::with_capacity(modules);
    let mut total = 0;
    for i in 0..modules {
        firsts.push(total);
        total += usize::from(u16_at(info, 4 + modules * 2 + i * 2)?);
    }
    let offsets_at = 4 + modules * 4;
    let names = info
        .get(offsets_at + total * 4..)
        .context("truncated DBI file names")?;
    let same = |module: usize, sources: &[String]| -> Result<bool> {
        ensure!(module < modules, "no such DBI module");
        if usize::from(u16_at(info, 4 + modules * 2 + module * 2)?) != sources.len() {
            return Ok(false);
        }
        for (i, source) in sources.iter().enumerate() {
            let at = u32_at(info, offsets_at + (firsts[module] + i) * 4)? as usize;
            let name = names.get(at..).context("bad file name")?;
            if !name.starts_with(source.as_bytes()) || name.get(source.len()) != Some(&0) {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let mut edits = Vec::new();
    for &(module, sources) in changed {
        if !same(module, sources)? {
            edits.push((module, sources));
        }
    }
    if edits.is_empty() {
        return Ok(());
    }
    let mut info = FileInfo::read(dbi)?;
    // Later modules first, so earlier modules' first files stay put.
    edits.sort_unstable_by_key(|&(module, _)| std::cmp::Reverse(module));
    for (module, sources) in edits {
        let count =
            u16::try_from(sources.len()).map_err(|e| int_context(e, "too many source files"))?;
        let mut files = Vec::with_capacity(sources.len());
        for source in sources {
            files.push(info.name(source)?);
        }
        let first = firsts[module];
        let old = usize::from(info.counts[module]);
        info.offsets.splice(first..first + old, files);
        info.counts[module] = count;
        let at = crate::edits::module_record(dbi, module)?;
        dbi.get_mut(at + 48..at + 50)
            .context("truncated DBI module")?
            .copy_from_slice(&count.to_le_bytes());
    }
    info.write(dbi)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DBI stream of two module records and an empty file-info table.
    fn dbi() -> Vec<u8> {
        let mut dbi = vec![0u8; 64];
        for name in ["a.obj", "b.obj"] {
            let mut record = vec![0u8; 64];
            for _ in 0..2 {
                record.extend_from_slice(name.as_bytes());
                record.push(0);
            }
            record.resize(record.len().next_multiple_of(4), 0);
            dbi.extend_from_slice(&record);
        }
        let modules = (dbi.len() - 64) as u32;
        dbi[24..28].copy_from_slice(&modules.to_le_bytes());
        dbi.extend_from_slice(&[0; 4]);
        dbi[36..40].copy_from_slice(&4u32.to_le_bytes());
        dbi
    }

    fn files(dbi: &[u8]) -> Vec<Vec<String>> {
        let info = FileInfo::read(dbi).unwrap();
        let names: FxHashMap<u32, String> = (info.ids.iter())
            .map(|(name, &id)| (id, String::from_utf8(name.clone()).unwrap()))
            .collect();
        let mut at = 0;
        (info.counts.iter())
            .map(|&count| {
                let files = &info.offsets[at..at + usize::from(count)];
                at += usize::from(count);
                files.iter().map(|id| names[id].clone()).collect()
            })
            .collect()
    }

    #[test]
    fn re_placed_modules_take_their_new_source_files() {
        let mut dbi = dbi();
        let s = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        add_file_info(&mut dbi, &[&s(&["x.c", "h.h"]), &s(&["y.c"])], false).unwrap();
        let unchanged = dbi.clone();
        replace_file_info(&mut dbi, &[(0, &s(&["x.c", "h.h"]))]).unwrap();
        assert_eq!(dbi, unchanged);
        let (first, second) = (s(&["x.c", "g.h", "h.h"]), s(&["h.h"]));
        replace_file_info(&mut dbi, &[(0, &first), (1, &second)]).unwrap();
        assert_eq!(files(&dbi), [first, second]);
        let at = crate::edits::module_record(&dbi, 0).unwrap();
        assert_eq!(u16_at(&dbi, at + 48).unwrap(), 3);
        assert!(replace_file_info(&mut dbi, &[(2, &s(&[]))]).is_err());
    }
}
