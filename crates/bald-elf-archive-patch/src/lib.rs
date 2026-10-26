//! Prove regular ELF archive edits against ordered membership and object
//! fingerprints. The archive index is deliberately irrelevant: ELF expands
//! all members and resolves them itself. Thin archives remain separate files.

pub mod resize;
mod thin;

use bald_input_cache_check::{blob_check, rewritten_blob_check};
use bald_input_cache_format::{CacheEntryRecord, Loaded};
use bald_input_cache_patch::{CachedPatch, PatchCandidate, PatchFile, PatchMode};
use bald_input_cache_state::Record;
use bald_input_fingerprint::probe_hash;
use bald_input_name::NoteTime;
use bald_input_note::Note;
use bald_input_patch_bytes::InputBytes;
use rustc_hash::FxHashSet;
use std::sync::Arc;

struct Member<'a> {
    name: &'a str,
    offset: usize,
    data: &'a [u8],
}

fn members(data: &[u8]) -> Option<Vec<Member<'_>>> {
    data.strip_prefix(bald_ar::ARCHIVE_MAGIC)?;
    let mut result = Vec::new();
    let mut long = &[][..];
    let mut names = FxHashSet::default();
    let mut at = 8;
    while at < data.len() {
        let member = bald_ar::Header::at(data, at)
            .ok()?
            .regular_member(data, &mut long)?;
        if let Some(name) = member.name {
            let name = std::str::from_utf8(name).ok()?;
            if !name.starts_with("__.SYMDEF") {
                if name.is_empty() || !names.insert(name) {
                    return None;
                }
                result.push(Member {
                    name,
                    offset: member.offset,
                    data: member.data,
                });
            }
        }
        at = member.next;
    }
    Some(result)
}

/// An ordered membership proof, not a digest of member contents. The member
/// fingerprints separately prove symbols, relocations and layout compatibility.
pub fn archive_blob(path: &str, data: &[u8], recorded: impl Fn(&str) -> bool) -> Option<Vec<u8>> {
    if data.starts_with(bald_ar::THIN_MAGIC) {
        return thin::blob(data);
    }
    let members = members(data)?;
    let mut order = Vec::new();
    for member in members {
        order.extend_from_slice(&(member.name.len() as u64).to_le_bytes());
        order.extend_from_slice(member.name.as_bytes());
        let key = format!("{path}({})", member.name);
        // ELF ignores foreign members (including Rust metadata). Record that
        // classification so changing metadata into ELF/bitcode cannot silently
        // introduce a provider. Unselected native/IR members remain immutable.
        let linkable = member.data.starts_with(b"\x7fELF")
            || member.data.starts_with(b"BC\xc0\xde")
            || member.data.starts_with(b"\xde\xc0\x17\x0b");
        order.push(u8::from(linkable));
        let hash = if !recorded(&key) && linkable {
            probe_hash(member.data)
        } else {
            0
        };
        order.extend_from_slice(&hash.to_le_bytes());
    }
    let mut blob = b"BELFAR\0\x01".to_vec();
    blob.extend_from_slice(&probe_hash(&order).to_le_bytes());
    Some(blob)
}

/// Synthetic archive records carry only the membership proof. Ordinary
/// object records retain all member fingerprints and output placements.
pub fn archive_records<'a>(notes: &'a [Note<'_>]) -> Vec<Record<'a>> {
    notes
        .iter()
        .filter(|note| {
            note.data.starts_with(bald_ar::THIN_MAGIC)
                || members(note.data)
                    .is_some_and(|members| members.iter().any(|m| m.data.starts_with(b"\x7fELF")))
        })
        .map(|note| Record {
            path: &note.path,
            size: note.size,
            mtime_ns: note.time.mtime_ns,
            stamp: if note.racy {
                !note.time.stamp
            } else {
                note.time.stamp
            },
            nsyms: 0,
            first_global: 0,
            strtab_len: 0,
            symtab_hash: 0,
            meta: &[],
            sig: &[],
            seclens: &[],
            gcpre: None,
            mergescan: Vec::new(),
            data: note.data,
            jobs: Vec::new(),
            opaque: Box::default(),
            deletions: Vec::new(),
            sym_slots: Vec::new(),
            fde_slots: Vec::new(),
            dynsym_slots: Vec::new(),
        })
        .collect()
}

fn object(
    loaded: &Loaded<'_>,
    output: &[u8],
    c: &PatchCandidate<'_>,
    data: InputBytes,
    hash: u64,
    time: Option<NoteTime>,
    key: &str,
) -> Option<PatchFile> {
    let input_size = data.len() as u64;
    let aarch64_be =
        data.get(..6) == Some(b"\x7fELF\x02\x02") && data.get(18..20) == Some(&[0, 183]);
    let transcoded = bald_input_elf32::needs_transcoding(&data);
    let data = if transcoded {
        let storage = bald_input_storage::LinkStorage::new();
        bald_input_elf32::transcode(&storage, key, &data)
            .ok()?
            .to_vec()
            .into()
    } else {
        data
    };
    let entry = loaded
        .index
        .get(key.as_bytes())
        .filter(|e| e.patch_intact())?;
    if transcoded || data.get(18..20) == Some(&21u16.to_le_bytes()) {
        let old = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)?;
        let new = bald_input_fingerprint::fingerprint(&data)?;
        // Other transcoded targets retain the existing in-place proof.
        // AArch64 BE uses raw ABS/PREL fields and explicit BE size repairs.
        if !aarch64_be && old.incremental && old.sym_sizes != new.sym_sizes {
            return None;
        }
        if let Some(section) = old.eh_shndx
            && old.sechash.get(section.index()) != new.secs.get(section.index()).map(|s| &s.sechash)
        {
            return None;
        }
        if !aarch64_be
            && new.secs.iter().enumerate().any(|(i, s)| {
                matches!(
                    old.check(bald_input_types::SectionId::from_usize_unchecked(i)),
                    bald_input_fingerprint::SectionCheck::Hashed
                        | bald_input_fingerprint::SectionCheck::Output
                ) && old.sizes.get(i).copied() != Some(s.body.len as u32)
            })
        {
            return None;
        }
    }
    let offset = entry.patch.as_ptr() as usize - loaded.base;
    let mut file = bald_input_cache_patch::build_patch_file(
        Some(CachedPatch {
            patch: entry.patch,
            patch_file_off: offset,
            entry_mtime_off: CacheEntryRecord::mtime_field_offset(entry.entry_off)?,
            incremental: loaded.incremental,
        }),
        c,
        data,
        hash,
        time,
        output,
    )?;
    file.input_size = input_size;
    if output.get(4..6) == Some(&[2, 2]) {
        for section in &mut file.secs {
            if let PatchMode::FieldWrites { writes } = &mut section.mode {
                for write in writes {
                    if write.width != 8 {
                        return None;
                    }
                    write.value = u64::from_le_bytes(write.value.to_be_bytes());
                }
            }
        }
    }
    let mut writes: Vec<(usize, Vec<u8>)> = file
        .symsize_commits
        .iter()
        .map(|c| (c.cache_offset, c.size.to_le_bytes().to_vec()))
        .collect();
    writes.extend(
        file.additional_checks
            .iter()
            .map(|(at, word)| (*at, word.to_le_bytes().to_vec())),
    );
    for sec in &file.secs {
        if let Some(at) = sec.sechash_field_off {
            writes.push((at, sec.new_sechash.to_le_bytes().to_vec()));
        }
        if let Some(at) = sec.winhash_field_off {
            writes.push((at, sec.new_winhash.to_le_bytes().to_vec()));
        }
        if let PatchMode::Resize {
            snapshot_file_off,
            new_rela,
            ..
        } = &sec.mode
        {
            writes.push((*snapshot_file_off, new_rela.clone()));
        }
    }
    file.new_patch_check = rewritten_blob_check(
        entry.patch,
        offset,
        writes.iter().map(|(at, bytes)| (*at, bytes.as_slice())),
    )?;
    Some(file)
}

/// Build one transaction for a loose object or a whole regular archive.
/// Every member is proven before any mutation; a torn commit invalidates the
/// shared output identity exactly as a loose-object patch does.
pub fn build(
    loaded: &Loaded<'_>,
    output: &[u8],
    c: &PatchCandidate<'_>,
    data: InputBytes,
    hash: u64,
    time: Option<NoteTime>,
) -> Option<PatchFile> {
    if data.starts_with(bald_ar::THIN_MAGIC) {
        return thin::build(loaded, c, data, hash, time);
    }
    if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return object(loaded, output, c, data, hash, time, c.cache_path);
    }
    // Renamed archives need member cache keys renamed together; until that
    // transaction exists a full link is necessary.
    if c.renamed {
        return None;
    }
    let archive = loaded
        .index
        .get(c.cache_path.as_bytes())
        .filter(|e| e.patch_intact())?;
    if archive.patch
        != archive_blob(c.cache_path, &data, |key| {
            loaded.index.contains_key(key.as_bytes())
        })?
    {
        return None;
    }
    // Large native members can retain the original mapping. Small archives
    // keep their existing owned route; conversions append lazily to a copy.
    let (owned, shared) = if data.len() > bald_input_patch_bytes::MAP_ABOVE_BYTES {
        (None, Some(Arc::new(data)))
    } else {
        (Some(data), None)
    };
    let data = shared.as_deref().or(owned.as_ref())?;
    let members = members(data)?;
    let mut source = shared.is_none().then(|| data.to_vec());
    let mut member_drifts = Vec::new();
    let mut files = Vec::new();
    for member in members {
        let key = format!("{}({})", c.cache_path, member.name);
        if !loaded.index.contains_key(key.as_bytes()) {
            continue;
        }
        let mut file = object(
            loaded,
            output,
            c,
            match &shared {
                Some(owner) => InputBytes::view(
                    owner.clone(),
                    member.offset..member.offset.checked_add(member.data.len())?,
                )?,
                None => member.data.to_vec().into(),
            },
            hash,
            time,
            &key,
        )?;
        let base = if bald_input_elf32::needs_transcoding(member.data) {
            let source = source.get_or_insert_with(|| data.to_vec());
            let base = source.len();
            source.extend_from_slice(&file.data);
            base
        } else {
            member.offset
        };
        if !file.drifted.is_empty() {
            member_drifts.push(bald_elf_drift::Member {
                data: base..base.checked_add(file.data.len())?,
                path: key,
                sections: std::mem::take(&mut file.drifted),
            });
        }
        for sec in &mut file.secs {
            sec.src_off = sec.src_off.checked_add(base)?;
        }
        files.push(file);
    }
    let mut combined = files.pop()?;
    combined.additional_checks.push((
        CacheEntryRecord::patch_check_field_offset(combined.entry_mtime_off),
        combined.new_patch_check,
    ));
    for file in files {
        combined.branches_changed |= file.branches_changed;
        combined.protected_tails.extend(file.protected_tails);
        combined.route_changes.extend(file.route_changes);
        combined.additional_checks.extend(file.additional_checks);
        combined.symbol_sizes_changed |= file.symbol_sizes_changed;
        combined.secs.extend(file.secs);
        combined.symsize_commits.extend(file.symsize_commits);
        combined.additional_checks.push((
            CacheEntryRecord::patch_check_field_offset(file.entry_mtime_off),
            file.new_patch_check,
        ));
    }
    combined.member_drifts = (!member_drifts.is_empty()).then(|| member_drifts.into_boxed_slice());
    // Drift facts retain every member's option-sensitive effects.
    combined.entry_mtime_off = CacheEntryRecord::mtime_field_offset(archive.entry_off)?;
    combined.new_patch_check = blob_check(archive.patch);
    combined.input_size = data.len() as u64;
    combined.data = match source {
        Some(bytes) => bytes.into(),
        None => InputBytes::view(shared?, 0..combined.input_size as usize)?,
    };
    Some(combined)
}

/// Selected members are parsed without a loose-file cache key. Give them
/// recording IDs before output placement is collected, while retaining the
/// parser's original identity and avoiding any synthetic filesystem stat.
#[inline]
pub fn record_members<'a>(
    storage: &'a bald_input_storage::LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'a>,
    files: &mut [bald_input_types::FileRef<'a>],
) {
    if cache.is_enabled() {
        record_enabled_members(storage, cache, files);
    }
}

// Keep disabled-cache calls outside the enlarged member-recording frame.
#[inline(never)]
fn record_enabled_members<'a>(
    storage: &'a bald_input_storage::LinkStorage,
    cache: bald_input_cache_state::CacheRecorder<'a>,
    files: &mut [bald_input_types::FileRef<'a>],
) {
    let mut thin_sources = None;
    for file in files {
        if file.cache_record.is_some() || file.origin.archive_name_len() == 0 {
            continue;
        }
        let sources = thin_sources.get_or_insert_with(|| thin::sources(cache, storage));
        let identity = sources.get(file, cache, storage);
        let record = Record {
            path: identity.map_or(file.name, |identity| identity.path),
            size: identity.map_or(file.data.len() as u64, |identity| identity.size),
            mtime_ns: identity.map_or(0, |identity| identity.time.mtime_ns),
            stamp: identity.map_or(0, |identity| identity.time.stamp),
            nsyms: file.symbols.len() as u32,
            first_global: file.first_global as u32,
            strtab_len: file.strtab.len() as u64,
            symtab_hash: 0,
            meta: file.gsym_meta,
            sig: &[],
            seclens: file.sec_name_lens,
            gcpre: None,
            mergescan: Vec::new(),
            data: file.data,
            jobs: Vec::new(),
            opaque: Box::default(),
            deletions: Vec::new(),
            sym_slots: Vec::new(),
            fde_slots: Vec::new(),
            dynsym_slots: Vec::new(),
        };
        let id = bald_input_cache_state::push_record(cache, record);
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        *file = unsafe {
            storage.retain_borrowed(bald_input_types::ObjectFile {
                cache_record: id,
                ..(**file).clone()
            })
        };
    }
}

/// Backing identities and selected-member keys, indexed once per cache write.
/// Avoid a scan of every archive for each of a large link's object records.
pub struct ArchiveInputs<'a> {
    ranges: Vec<(usize, usize, &'a Note<'a>)>,
    recorded: FxHashSet<&'a str>,
    records: usize,
    sources: std::collections::HashMap<&'a str, &'a Note<'a>>,
}

impl<'a> ArchiveInputs<'a> {
    pub fn new(notes: &'a [Note<'a>], records: &'a [Record<'a>]) -> Self {
        let mut ranges: Vec<_> = notes
            .iter()
            .filter(|n| n.data.starts_with(bald_ar::ARCHIVE_MAGIC))
            .map(|n| {
                let start = n.data.as_ptr() as usize;
                (start, start + n.data.len(), n)
            })
            .collect();
        ranges.sort_unstable_by_key(|r| r.0);
        Self {
            ranges,
            recorded: records.iter().map(|r| r.path).collect(),
            records: records.len(),
            sources: notes.iter().map(|n| (n.path.as_str(), n)).collect(),
        }
    }

    /// A live archive mapping can change underneath the output it certified.
    /// Refuse its fingerprints unless the backing input kept its read identity.
    pub fn stable_data<'b>(&self, record: &Record<'b>) -> &'b [u8] {
        let start = record.data.as_ptr() as usize;
        let before = self.ranges.partition_point(|range| range.0 <= start);
        if let Some(&(_, end, note)) = before.checked_sub(1).and_then(|i| self.ranges.get(i))
            && start
                .checked_add(record.data.len())
                .is_some_and(|last| last <= end)
        {
            return if std::fs::metadata(&note.path).is_ok_and(|md| {
                md.len() == note.size && bald_input_name::note_time(&md) == note.time
            }) {
                record.data
            } else {
                &[]
            };
        }
        // Native loose views already receive the store's final identity check.
        // Keep the extra backing-file proof for archives and conversions.
        if self.sources.get(record.path).is_some_and(|note| {
            std::ptr::eq(note.data, record.data)
                && !note.data.starts_with(bald_ar::THIN_MAGIC)
                && !note.data.starts_with(bald_ar::ARCHIVE_MAGIC)
        }) {
            return record.data;
        }
        let note = self.sources.get(record.path).copied().or_else(|| {
            let mut matches = record.path.match_indices('(').filter_map(|(at, _)| {
                self.sources
                    .get(&record.path[..at])
                    .copied()
                    .filter(|n| n.data.starts_with(bald_ar::ARCHIVE_MAGIC))
            });
            let found = matches.next()?;
            matches.next().is_none().then_some(found)
        });
        if let Some(note) = note
            && !std::fs::metadata(&note.path).is_ok_and(|md| {
                md.len() == note.size && bald_input_name::note_time(&md) == note.time
            })
        {
            return &[];
        }
        record.data
    }

    pub fn record_blob(&self, record: &Record<'_>) -> Option<Vec<u8>> {
        // A repeated whole archive can place several copies of one member.
        // The path index retains only one record, so it cannot prove them all.
        if self.recorded.len() != self.records {
            return None;
        }
        archive_blob(record.path, self.stable_data(record), |key| {
            self.recorded.contains(key)
        })
    }
}
