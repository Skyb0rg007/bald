use crate::Captured;
use bald_binary_read::{read_u32_le, read_u64_le};
use bald_input_cache_types::SectionCopyRecord;
use bald_input_fingerprint::probe_hash;
use bald_input_types::SectionId;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub struct Record {
    pub size: u64,
    pub hash: u64,
    pub jobs: Vec<SectionCopyRecord>,
}
pub struct Blueprint {
    pub records: BTreeMap<String, Record>,
}
pub fn path(compact: &Path) -> PathBuf {
    bald_input_cache_io::side_file(compact, ".layout")
}
const MAGIC: &[u8; 8] = b"BCLAY\0\x02\0";
const MAX: usize = 16 << 20;

/// Generation and strict namespace identity bind this auxiliary record to the
/// actual compact ledger. Missing or torn pairs only decline lazy patching.
pub fn prepare(
    generation: [u8; 16],
    arguments: u64,
    pending: Vec<Captured<'_>>,
    notes: &[bald_input_note::Note<'_>],
) -> Option<Vec<u8>> {
    let mut records = BTreeMap::new();
    let sources = notes
        .iter()
        .map(|n| {
            (
                (n.path.as_str(), n.data.as_ptr() as usize, n.data.len()),
                (),
            )
        })
        .collect::<BTreeMap<_, _>>();
    for input in pending {
        if !sources.contains_key(&(
            input.path,
            input.source.as_ptr() as usize,
            input.source.len(),
        )) {
            continue;
        }
        if records.contains_key(input.path) {
            return None;
        }
        records.insert(
            input.path,
            Record {
                size: input.source.len() as u64,
                hash: input.hash,
                jobs: input.jobs,
            },
        );
    }
    if records.is_empty() || records.len() > 65536 {
        return None;
    }
    let mut bytes = Vec::from(MAGIC.as_slice());
    bytes.extend_from_slice(&generation);
    bytes.extend_from_slice(&arguments.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&(records.len() as u64).to_le_bytes());
    for (name, record) in records {
        bytes.extend_from_slice(&u32::try_from(name.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(record.jobs.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(&record.size.to_le_bytes());
        bytes.extend_from_slice(&record.hash.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        for job in record.jobs {
            bytes.extend_from_slice(&(job.section.index() as u64).to_le_bytes());
            bytes.extend_from_slice(&job.output_offset.to_le_bytes());
            bytes.extend_from_slice(&job.size.to_le_bytes());
        }
        if bytes.len() > MAX {
            return None;
        }
    }
    let digest = probe_hash(&bytes[40..]);
    bytes[32..40].copy_from_slice(&digest.to_le_bytes());
    Some(bytes)
}
pub fn publish(compact: &Path, bytes: &[u8]) -> Option<()> {
    let target = path(compact);
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent).ok()?;
    file.write_all(bytes).ok()?;
    file.persist(target).ok()?;
    Some(())
}

pub fn load(compact: &Path, generation: [u8; 16], arguments: u64) -> Option<Blueprint> {
    let target = path(compact);
    let file = bald_input_cache_io::open_regular(&target, false).ok()?;
    if file.metadata().ok()?.len() > MAX as u64 {
        return None;
    }
    let mut data = Vec::new();
    file.take((MAX + 1) as u64).read_to_end(&mut data).ok()?;
    if data.len() > MAX {
        return None;
    }
    if data.get(..8)? != MAGIC
        || data.get(8..24)? != generation
        || read_u64_le(&data, 24)? != arguments
        || read_u64_le(&data, 32)? != probe_hash(data.get(40..)?)
    {
        return None;
    }
    let count = usize::try_from(read_u64_le(&data, 40)?).ok()?;
    if !(1..=65536).contains(&count) {
        return None;
    }
    let mut records = BTreeMap::new();
    let mut at = 48usize;
    for _ in 0..count {
        let len = read_u32_le(&data, at)? as usize;
        let jobs = read_u32_le(&data, at + 4)? as usize;
        let size = read_u64_le(&data, at + 8)?;
        let hash = read_u64_le(&data, at + 16)?;
        at = at.checked_add(24)?;
        let end = at.checked_add(len)?;
        let name = std::str::from_utf8(data.get(at..end)?).ok()?.to_owned();
        at = end;
        if jobs > 65536 || jobs.checked_mul(24)? > data.len().checked_sub(at)? {
            return None;
        }
        let mut places = Vec::with_capacity(jobs);
        for _ in 0..jobs {
            places.push(SectionCopyRecord::new(
                SectionId::try_from_usize(usize::try_from(read_u64_le(&data, at)?).ok()?)?,
                read_u64_le(&data, at + 8)?,
                read_u64_le(&data, at + 16)?,
            ));
            at = at.checked_add(24)?;
        }
        if records
            .insert(
                name,
                Record {
                    size,
                    hash,
                    jobs: places,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    (at == data.len()).then_some(Blueprint { records })
}
