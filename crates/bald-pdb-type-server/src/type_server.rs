//! Compiler PDB dependencies (LF_TYPESERVER2). Type and item indices in these
//! files are independent; unlike embedded .debug$T they cannot share a map.
use crate::{
    msf, put16, put32,
    types::{FIRST, Record, Reference, Space, cstring_end, parse_record, records, u16_at, u32_at},
};
use anyhow::{Context, Result, ensure};
use bald_error::implementation::integer_context as int_context;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};

pub struct Dependency<'a> {
    pub guid: [u8; 16],
    pub age: u32,
    pub name: &'a str,
}

impl<'a> Dependency<'a> {
    pub fn parse(section: &'a [u8]) -> Result<Option<Self>> {
        if section.len() < 8 || u16_at(section, 6)? != 0x1515 {
            return Ok(None);
        }
        ensure!(
            u32_at(section, 0)? == 4,
            "unsupported CodeView type signature"
        );
        let recs = records(&section[4..])?;
        ensure!(
            recs.len() == 1,
            "LF_TYPESERVER2 must be the only object type record"
        );
        let rec = recs[0];
        let guid = rec
            .get(4..20)
            .context("truncated type-server GUID")?
            .try_into()
            .unwrap();
        let age = u32_at(rec, 20)?;
        let end = cstring_end(rec, 24)?;
        let name =
            std::str::from_utf8(&rec[24..end - 1]).context("type-server path is not UTF-8")?;
        ensure!(!name.is_empty(), "empty type-server PDB path");
        Ok(Some(Self { guid, age, name }))
    }

    pub fn resolve(&self, module: &str, output_dir: Option<&Path>) -> Result<PathBuf> {
        self.search_paths(module, output_dir).into_iter().find(|p| p.is_file())
            .with_context(|| format!("type-server PDB `{}` was not found at its recorded path, beside `{module}`, or in the output directory", self.name))
    }

    /// Explicit command-line PDBs are registered by GUID, independent of
    /// their replay location or filename. The merger still validates age.
    pub fn resolve_with_inputs(
        &self,
        module: &str,
        output_dir: Option<&Path>,
        inputs: &[([u8; 16], PathBuf)],
    ) -> Result<PathBuf> {
        if let Some((_, path)) = inputs.iter().find(|(guid, _)| *guid == self.guid) {
            return Ok(path.clone());
        }
        self.resolve(module, output_dir)
    }

    pub fn search_paths(&self, module: &str, output_dir: Option<&Path>) -> Vec<PathBuf> {
        let file = self.name.rsplit(['/', '\\']).next().unwrap();
        // An archive member is named `archive(member)`.
        let object = module
            .strip_suffix(')')
            .and_then(|named| named.rsplit_once('('))
            .map_or(module, |(archive, _)| archive);
        let parent = object.rfind(['/', '\\']).map_or("", |at| &object[..=at]);
        let mut candidates = vec![
            PathBuf::from(self.name),
            PathBuf::from(format!("{parent}{file}")),
        ];
        if let Some(dir) = output_dir {
            candidates.push(dir.join(file));
        }
        candidates
    }

    pub fn validate(&self, guid: [u8; 16], age: u32) -> Result<()> {
        ensure!(
            guid == self.guid,
            "type-server PDB GUID does not match LF_TYPESERVER2"
        );
        // /Zi appends records as additional objects compile into the same PDB.
        // Earlier objects legitimately name an older age of the current file.
        ensure!(
            age >= self.age,
            "type-server PDB age {age} precedes required age {}",
            self.age
        );
        Ok(())
    }
}

pub struct Server {
    pub guid: [u8; 16],
    pub age: u32,
    pub types: Vec<Vec<u8>>,
    pub ids: Vec<Vec<u8>>,
}

fn type_records(stream: &[u8]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        u32_at(stream, 0)? == 20040203,
        "unsupported type-server TPI/IPI version"
    );
    let header = u32_at(stream, 4)? as usize;
    ensure!(
        header >= 56 && header <= stream.len(),
        "invalid TPI/IPI header size"
    );
    let first = u32_at(stream, 8)?;
    let end = u32_at(stream, 12)?;
    ensure!(
        first == FIRST && end >= first,
        "invalid TPI/IPI index range"
    );
    let size = u32_at(stream, 16)? as usize;
    ensure!(size <= stream.len() - header, "truncated TPI/IPI records");
    let records = records(&stream[header..header + size])?;
    ensure!(
        records.len() == (end - first) as usize,
        "TPI/IPI record count mismatch"
    );
    Ok(records.into_iter().map(<[u8]>::to_vec).collect())
}

impl Server {
    /// Read the type-server PDB at `path`.
    pub fn load(path: &Path) -> Result<Self> {
        let context = || format!("reading type-server `{}`", path.display());
        Self::read(&std::fs::read(path).with_context(context)?).with_context(context)
    }

    /// Parse every TPI then IPI record, checking each is in its stream's
    /// namespace.
    pub fn parse_records<'a>(&'a self, references: &mut Vec<Reference>) -> Result<Vec<Record<'a>>> {
        self.types
            .iter()
            .map(|bytes| (bytes, Space::Type))
            .chain(self.ids.iter().map(|bytes| (bytes, Space::Id)))
            .map(|(bytes, expected)| {
                let record = parse_record(bytes, references)?;
                ensure!(
                    record.space == expected,
                    "type-server record is in the wrong TPI/IPI namespace"
                );
                Ok(record)
            })
            .collect()
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        let msf = msf::Reader::new(bytes)?;
        let info = msf
            .stream(1)?
            .context("type-server PDB has no info stream")?;
        let guid = info
            .get(12..28)
            .context("truncated PDB info GUID")?
            .try_into()
            .unwrap();
        let age = u32_at(&info, 8)?;
        let types = type_records(
            &msf.stream(2)?
                .context("type-server PDB has no TPI stream")?,
        )?;
        let mut ids = match msf.stream(4)? {
            Some(stream) if !stream.is_empty() => type_records(&stream)?,
            _ => Vec::new(),
        };
        // Linker-produced PDBs can use a /names offset instead of LF_STRING_ID.
        // Convert that source reference back to a normal item dependency before
        // merging, retaining its file and line without stale input module IDs.
        if ids.iter().any(|r| u16_at(r, 2).ok() == Some(0x1607)) {
            let names_index =
                named_stream(&info, b"/names")?.context("type-server PDB has no /names stream")?;
            let names = msf
                .stream(names_index)?
                .context("type-server /names stream is absent")?;
            ensure!(
                u32_at(&names, 0)? == 0xeffeeffe && u32_at(&names, 4)? == 1,
                "unsupported PDB /names format"
            );
            let size = u32_at(&names, 8)? as usize;
            let strings = names
                .get(
                    12..12usize
                        .checked_add(size)
                        .context("PDB /names size overflow")?,
                )
                .context("truncated PDB /names strings")?;
            let mut strings_to_ids = FxHashMap::default();
            let count = ids.len();
            for i in 0..count {
                if u16_at(&ids[i], 2)? != 0x1607 {
                    continue;
                }
                ensure!(ids[i].len() >= 18, "truncated LF_UDT_MOD_SRC_LINE");
                let offset = u32_at(&ids[i], 8)?;
                let id = if let Some(&id) = strings_to_ids.get(&offset) {
                    id
                } else {
                    let start = offset as usize;
                    let end = cstring_end(strings, start)?;
                    let mut rec = vec![0; 8];
                    put16(&mut rec, 2, 0x1605);
                    rec.extend_from_slice(&strings[start..end]);
                    for n in (1..=(4 - rec.len() % 4) % 4).rev() {
                        rec.push(0xf0 + n as u8);
                    }
                    let length = u16::try_from(rec.len() - 2).map_err(|error| {
                        int_context(error, "type-server source path is too long")
                    })?;
                    put16(&mut rec, 0, length);
                    let id = FIRST
                        .checked_add(u32::try_from(ids.len())?)
                        .context("type-server ID overflow")?;
                    ids.push(rec);
                    strings_to_ids.insert(offset, id);
                    id
                };
                ids[i].truncate(16);
                put16(&mut ids[i], 0, 14);
                put16(&mut ids[i], 2, 0x1606);
                put32(&mut ids[i], 8, id);
            }
        }
        Ok(Self {
            guid,
            age,
            types,
            ids,
        })
    }
}

fn named_stream(info: &[u8], wanted: &[u8]) -> Result<Option<usize>> {
    let size = u32_at(info, 28)? as usize;
    let end = 32usize
        .checked_add(size)
        .context("PDB named-stream strings size overflow")?;
    let strings = info
        .get(32..end)
        .context("truncated PDB named-stream strings")?;
    let entries = u32_at(info, end)? as usize;
    let capacity = u32_at(info, end + 4)? as usize;
    ensure!(entries <= capacity, "invalid PDB named-stream hash size");
    let mut at = end + 8;
    let words = u32_at(info, at)? as usize;
    at += 4;
    ensure!(
        words <= capacity.div_ceil(32) && words <= info.len().saturating_sub(at) / 4,
        "invalid PDB named-stream bit vector"
    );
    let mut present = 0usize;
    for i in 0..words {
        present += u32_at(info, at + i * 4)?.count_ones() as usize;
    }
    ensure!(
        present == entries,
        "PDB named-stream present count mismatch"
    );
    at += words * 4;
    let deleted = u32_at(info, at)? as usize;
    at += 4;
    ensure!(
        deleted <= capacity.div_ceil(32) && deleted <= info.len().saturating_sub(at) / 4,
        "invalid PDB named-stream deleted vector"
    );
    at += deleted * 4;
    ensure!(
        entries <= info.len().saturating_sub(at) / 8,
        "truncated PDB named-stream entries"
    );
    for _ in 0..entries {
        let offset = u32_at(info, at)? as usize;
        let stream = u32_at(info, at + 4)? as usize;
        let end = cstring_end(strings, offset)?;
        if &strings[offset..end - 1] == wanted {
            return Ok(Some(stream));
        }
        at += 8;
    }
    Ok(None)
}
