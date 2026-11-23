//! Ordered CTF sources and optional sealed relabel proofs for incremental links.
use anyhow::{Context, Result, ensure};
use bald_elf_replace_elf::Elf;
use bald_input_load::InputContext;
use bald_input_types::FileRef;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAGIC: &[u8; 8] = b"BCTFSRC3";
const LABEL_MAGIC: &[u8; 8] = b"BCTFLAB1";
const MAX_MANIFEST: u64 = 64 << 20;

fn store(context: &InputContext<'_>, suffix: &str, magic: &[u8; 8], payload: &[u8]) -> Result<()> {
    let Some(cache) = context.cache_read().cache_path() else { return Ok(()) };
    ensure!(payload.len() as u64 + 32 <= MAX_MANIFEST, "CTF source manifest limit exceeded");
    let mut bytes = Vec::with_capacity(payload.len() + 32);
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&context.cache_recorder().next_generation());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&bald_input_fingerprint::probe_hash(&bytes).to_le_bytes());
    bald_atomic_write::replace(&bald_input_cache_io::side_file(cache, suffix), &bytes)?;
    Ok(())
}

/// Cache writes are best effort; unavailable proofs retain the full metadata merger.
pub fn record(
    context: &InputContext<'_>,
    files: &[FileRef<'_>],
    active: &[(usize, usize)],
    labels: Option<&[u8]>,
) -> Result<()> {
    if context.cache_read().cache_path().is_none() {
        return Ok(());
    }
    let mut bytes = Vec::new();
    let mut previous = None;
    for &(file_index, _) in active {
        if previous == Some(file_index) {
            continue;
        }
        previous = Some(file_index);
        let file = files[file_index];
        bytes.extend_from_slice(&u32::try_from(file.name.len())?.to_le_bytes());
        bytes.extend_from_slice(&file.origin.archive_name_len().to_le_bytes());
        bytes.extend_from_slice(file.name.as_bytes());
    }
    store(context, ".ctf-sources", MAGIC, &bytes)?;
    if let Some(labels) = labels {
        // The ordered source manifest remains usable if an optional proof is
        // too large, interrupted or cannot be stored beside it.
        let _ = store(context, ".ctf-labels", LABEL_MAGIC, labels);
    }
    Ok(())
}

/// Missing provenance needs an output check; invalid existing provenance fails closed.
pub fn renamed_source(context: &InputContext<'_>, renamed: &[(String, String)]) -> Result<Option<bool>> {
    let names = match sources(context) {
        Ok(names) => names,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let loaded = context.cache_read().loaded().context("missing active CTF source records")?;
    ensure!(names.iter().all(|source| loaded.index.contains_key(source.key.as_bytes())), "stale CTF source identities");
    Ok(Some(names.iter().any(|source| {
        renamed
            .iter()
            .any(|(old, _)| source.key == *old || source.archive == old.len() && &source.key[..source.archive] == old)
    })))
}

fn load(context: &InputContext<'_>, suffix: &str, magic: &[u8; 8]) -> Result<memmap2::Mmap> {
    let cache = context.cache_read();
    let loaded = cache.loaded().context("no CTF source generation")?;
    let path = bald_input_cache_io::side_file(cache.cache_path().context("no CTF source cache")?, suffix);
    let input = std::fs::File::open(path)?;
    let size = input.metadata()?.len();
    ensure!((32..=MAX_MANIFEST).contains(&size), "invalid CTF source manifest size");
    // SAFETY: proofs are published only by atomic replacement. This local
    // read-only mapping retains its opened generation and drops before a
    // fallback can remove the side file; it never maps the executable here.
    let bytes = unsafe { memmap2::MmapOptions::new().len(usize::try_from(size)?).map(&input) }?;
    ensure!(bytes.len() as u64 <= MAX_MANIFEST && bytes.len() >= 32, "invalid CTF source manifest size");
    let end = bytes.len() - 8;
    ensure!(&bytes[..8] == magic && bytes[8..24] == loaded.generation, "stale CTF source manifest");
    ensure!(
        u64::from_le_bytes(bytes[end..].try_into()?) == bald_input_fingerprint::probe_hash(&bytes[..end]),
        "damaged CTF source manifest"
    );
    Ok(bytes)
}

fn payload(bytes: &[u8]) -> &[u8] {
    &bytes[24..bytes.len() - 8]
}

struct SourceName {
    key: String,
    archive: usize,
}

fn sources(context: &InputContext<'_>) -> Result<Vec<SourceName>> {
    let bytes = load(context, ".ctf-sources", MAGIC)?;
    decode_sources(payload(&bytes))
}

fn decode_sources(bytes: &[u8]) -> Result<Vec<SourceName>> {
    let mut names = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let size = u32::from_le_bytes(bytes.get(at..at + 4).context("truncated CTF source")?.try_into()?) as usize;
        let archive =
            u32::from_le_bytes(bytes.get(at + 4..at + 8).context("truncated CTF origin")?.try_into()?) as usize;
        at += 8;
        let name = bytes
            .get(at..at.checked_add(size).context("CTF source size overflow")?)
            .context("truncated CTF source name")?;
        let key = std::str::from_utf8(name)?.to_owned();
        ensure!(archive <= key.len() && key.is_char_boundary(archive), "invalid CTF archive prefix");
        ensure!(archive == 0 || key[archive..].starts_with('(') && key.ends_with(')'), "invalid CTF archive source");
        names.push(SourceName { key, archive });
        at += size;
    }
    Ok(names)
}

fn ctf_state(data: &[u8]) -> (bool, bool) {
    let Ok(elf) = bald_elf64_view::Elf64View::parse(data) else { return (data.starts_with(b"\x7fELF"), false) };
    let mut empty = false;
    for section in elf.sections() {
        if elf.section_name_eq(section, b".ctf") && section.flags() & bald_elf_types::SHF_EXCLUDE == 0 {
            if section.size() != 0 {
                return (true, empty);
            }
            empty = true;
        }
    }
    (false, empty)
}

fn has_ctf(data: &[u8]) -> bool {
    ctf_state(data).0
}

fn needed(context: &InputContext<'_>, plan: &bald_input_cache_patch::PatchPlan) -> Result<bool> {
    let mut empty = Vec::new();
    for file in &plan.files {
        if let Some(members) = file.member_drifts.as_deref() {
            for member in members {
                let data = file.data.get(member.data.clone()).context("invalid CTF member range")?;
                let (active, inactive) = ctf_state(data);
                if active {
                    return Ok(true);
                }
                if inactive {
                    empty.push((member.path.as_str(), None));
                }
            }
        } else {
            let (active, inactive) = ctf_state(&file.data);
            if active {
                return Ok(true);
            }
            if inactive {
                empty.push((file.path.as_str(), Some(file.entry_mtime_off)));
            }
        }
    }
    if empty.is_empty() {
        return Ok(false);
    }
    // Size drift can remove the last dictionary while retaining its section.
    // A valid cold manifest proves whether each admitted source was active.
    // Cache-record offsets preserve this identity across positional renames.
    let active = sources(context)?;
    let loaded = context.cache_read().loaded().context("missing CTF source records")?;
    let mut keys = BTreeSet::new();
    let mut offsets = BTreeSet::new();
    for source in active {
        keys.insert(source.key.clone());
        let entry = loaded.index.get(source.key.as_bytes()).context("missing active CTF source record")?;
        if source.archive == 0 {
            offsets.insert(
                bald_input_cache_format::CacheEntryRecord::mtime_field_offset(entry.entry_off)
                    .context("invalid CTF source record")?,
            );
        }
    }
    Ok(empty.iter().any(|&(key, offset)| offset.map_or_else(|| keys.contains(key), |offset| offsets.contains(&offset))))
}

fn raw_objects<'a>(path: &'a str, data: &'a [u8], context: &InputContext<'_>) -> Result<Vec<(String, &'a [u8])>> {
    if !data.starts_with(b"!<arch>\n") {
        return Ok(vec![(path.to_owned(), data)]);
    }
    let loaded = context.cache_read().loaded().context("missing selected CTF members")?;
    let members = bald_elf_archive_patch::regular_members(data).context("unreadable CTF source archive")?;
    let mut objects = Vec::new();
    for (member, data) in members {
        let key = format!("{path}({member})");
        if loaded.index.contains_key(key.as_bytes()) {
            objects.push((key, data));
        } else {
            ensure!(!has_ctf(data), "unrecorded CTF archive member needs an ordered full merge");
        }
    }
    Ok(objects)
}

/// Retire ownership and source-name assumptions before a generic cache update.
pub fn invalidate_labels(context: &InputContext<'_>) -> Result<()> {
    let Some(cache) = context.cache_read().cache_path() else { return Ok(()) };
    retire_labels(&bald_input_cache_io::side_file(cache, ".ctf-labels"))
}

fn retire_labels(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("cannot invalidate stale CTF ownership proof"),
    }
}

/// Unknown newly selected sources still require full linking to establish order.
pub(crate) fn rebuild(context: &InputContext<'_>, changed: &[(&str, &[u8])]) -> Result<Option<Vec<u8>>> {
    // A generic edit can change source ownership while preserving output bytes.
    // Retire that assumption before any output or input-cache commit can occur.
    invalidate_labels(context)?;
    let names = sources(context)?;
    let loaded = context.cache_read().loaded().context("missing active CTF source records")?;
    ensure!(
        names.iter().all(|source| loaded.index.contains_key(source.key.as_bytes())),
        "renamed CTF source requires an ordered full merge"
    );
    let mut objects = BTreeMap::new();
    for &(name, data) in changed {
        for (key, bytes) in raw_objects(name, data, context)? {
            objects.insert(key, bytes);
        }
    }
    let known: BTreeSet<_> = names.iter().map(|source| source.key.as_str()).collect();
    ensure!(
        objects.iter().filter(|(_, data)| has_ctf(data)).all(|(key, _)| known.contains(key.as_str())),
        "new CTF source requires an ordered full merge"
    );
    let storage = bald_input_storage::LinkStorage::new();
    let mut inputs = Vec::with_capacity(names.len());
    let mut archives = BTreeMap::new();
    for source in &names {
        let name = source.key.as_str();
        let bytes = if let Some(data) = objects.get(name) {
            *data
        } else if source.archive != 0 {
            let archive = &name[..source.archive];
            let member = &name[source.archive + 1..name.len() - 1];
            if !archives.contains_key(archive) {
                let data = bald_input_load::shared::read_raw(context, Path::new(archive))?;
                let members =
                    bald_elf_archive_patch::regular_members(data).context("unreadable unchanged CTF archive")?;
                let mut index = BTreeMap::new();
                for (name, data) in members {
                    ensure!(index.insert(name, data).is_none(), "ambiguous CTF archive member");
                }
                archives.insert(archive, index);
            }
            *archives.get(archive).and_then(|index| index.get(member)).context("missing unchanged CTF member")?
        } else {
            bald_input_load::shared::read_raw(context, Path::new(name))?
        };
        inputs.push(bald_input_parse::parse_object(&storage, name, bytes)? as FileRef<'_>);
    }
    Ok(crate::merged(&inputs, false)?.map(|merged| merged.bytes))
}

/// Borrow only the CTF and its external-string context. Unsupported models,
/// compression, dynamic contexts and multiple dictionaries use the full parser.
fn raw_metadata<'a>(key: &'a str, data: &'a [u8]) -> Option<bald_ctf_relabel::Changed<'a>> {
    let elf = bald_elf64_view::Elf64View::parse(data).ok()?;
    let mut ctf = None;
    let mut symbols = None;
    for section in elf.sections() {
        if section.section_type() == bald_elf_types::SHT_SYMTAB && symbols.is_none() {
            symbols = Some(section);
        }
        if section.section_type() == bald_elf_types::SHT_DYNSYM {
            return None;
        }
        if elf.section_name_eq(section, b".ctf") && section.flags() & bald_elf_types::SHF_EXCLUDE == 0 {
            if ctf.is_some() || section.flags() & bald_elf_types::SHF_COMPRESSED != 0 {
                return None;
            }
            ctf = Some(&data[section.file_range(data.len())?]);
        }
    }
    let symbols = symbols?;
    bald_elf64_view::SymbolTable::parse(data, symbols).ok()?;
    let strings = elf.section(symbols.link() as usize)?;
    if strings.section_type() != bald_elf_types::SHT_STRTAB {
        return None;
    }
    let elf_strings = &data[strings.file_range(data.len())?];
    Some(bald_ctf_relabel::Changed { key, ctf, elf_strings })
}

fn relabel(
    context: &InputContext<'_>,
    plan: &bald_input_cache_patch::PatchPlan,
    current: &[u8],
    limits: bald_ctf_types::Limits,
) -> Option<bald_ctf_relabel::Outcome> {
    let sealed = load(context, ".ctf-labels", LABEL_MAGIC).ok()?;
    let count = plan.files.iter().map(|file| file.member_drifts.as_deref().map_or(1, <[_]>::len)).sum();
    let mut changed = Vec::with_capacity(count);
    for file in &plan.files {
        if let Some(members) = file.member_drifts.as_deref() {
            for member in members {
                changed.push(raw_metadata(&member.path, file.data.get(member.data.clone())?)?);
            }
        } else {
            changed.push(raw_metadata(&file.path, &file.data)?);
        }
    }
    bald_ctf_relabel::apply(payload(&sealed), current, &changed, limits).ok().flatten()
}

pub fn prepare(context: &InputContext<'_>, plan: &mut bald_input_cache_patch::PatchPlan) -> Result<()> {
    if !needed(context, plan)? {
        return Ok(());
    }
    let limits = crate::ctf_limits()?;
    let file = std::fs::File::open(context.cache_read().output_path().context("no CTF output")?)?;
    // SAFETY: the fast proof authenticated this output. Both local handles
    // drop before staging probes the executable's write lease.
    let image = unsafe { memmap2::Mmap::map(&file) }?;
    let elf = bald_elf64_view::Elf64View::parse(&image)?;
    let (index, section) = elf
        .sections()
        .enumerate()
        .find(|&(_, section)| elf.section_name_eq(section, b".ctf"))
        .context("new CTF output needs layout")?;
    let range = section.file_range(image.len()).context("CTF output section is out of bounds")?;
    let outcome = relabel(context, plan, &image[range.clone()], limits);
    let bytes = match outcome {
        Some(bald_ctf_relabel::Outcome::Unchanged) => None,
        Some(bald_ctf_relabel::Outcome::Bytes(bytes)) => Some(bytes),
        None => {
            let mut changed = Vec::new();
            for file in &plan.files {
                if let Some(members) = file.member_drifts.as_deref() {
                    for member in members {
                        changed.push((
                            member.path.as_str(),
                            file.data.get(member.data.clone()).context("invalid CTF member range")?,
                        ));
                    }
                } else if !file.data.starts_with(b"!<arch>\n") && !file.data.starts_with(b"!<thin>\n") {
                    changed.push((file.path.as_str(), &*file.data));
                }
            }
            Some(rebuild(context, &changed)?.unwrap_or_default())
        }
    };
    ensure!(
        section.flags() & bald_elf_types::SHF_ALLOC == 0
            && bytes.as_ref().is_none_or(|bytes| bytes.len() == range.len()),
        "merged CTF needs layout"
    );
    let offset = range.start as u64;
    // Raw source dictionaries must never overwrite synthesized CTF, even
    // when the proof says its bytes are unchanged by a body-only edit.
    for file in &mut plan.files {
        for sec in &mut file.secs {
            if sec.out_off.is_some_and(|at| at >= offset && at < offset + section.size()) {
                sec.out_off = None;
            }
        }
    }
    plan.metadata = bytes.map(|bytes| Box::new(bald_input_cache_patch::Metadata { section: index, offset, bytes }));
    Ok(())
}
/// Extend a re-place transaction with the regenerated CTF and its section header.
pub fn replace(
    context: &InputContext<'_>,
    elf: &Elf<'_>,
    changed: &[(&str, &[u8])],
    patched: &mut bald_elf_replace::Patched,
) -> Result<()> {
    let Some(index) = elf.find(b".ctf") else {
        ensure!(!changed.iter().any(|(_, data)| has_ctf(data)), "new CTF output needs layout");
        return Ok(());
    };
    let bytes = rebuild(context, changed)?.unwrap_or_default();
    let mut section = elf.sections[index];
    ensure!(section.flags & bald_elf_types::SHF_ALLOC == 0, "cannot re-place allocated CTF");
    let (offset, _) = patched.state.make_room(b".ctf", bytes.len() as u64, 0);
    section.offset = offset;
    section.size = bytes.len() as u64;
    patched.writes.put(offset, bytes);
    let headers = patched
        .state
        .regions
        .iter()
        .find(|region| region.name == b"section headers")
        .context("missing replacement section headers")?;
    patched.writes.put(headers.offset + index as u64 * 64, section.encode().to_vec());
    patched.length = patched.length.max(patched.state.end());
    patched.state.output_size = patched.length;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{decode_sources, raw_metadata};
    use bald_elf_replace_elf::Section;

    #[cfg(unix)]
    #[test]
    fn generic_rebuild_proof_retirement_fails_closed_and_is_repeatable() {
        use super::retire_labels;
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("bald-ctf-retire-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let proof = directory.join("generation.ctf-labels");
        std::fs::write(&proof, b"old ownership certificate").unwrap();
        let before = std::fs::read(&proof).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        let denied = retire_labels(&proof);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Privileged test runners may bypass directory permissions. Whenever
        // removal is denied, the certificate must remain and the error escape.
        assert_eq!(denied.is_err(), proof.exists());
        if proof.exists() {
            assert_eq!(std::fs::read(&proof).unwrap(), before);
        }
        retire_labels(&proof).unwrap();
        retire_labels(&proof).unwrap();
        assert!(!proof.exists());
        std::fs::create_dir(&proof).unwrap();
        assert!(retire_labels(&proof).is_err(), "non-NotFound removal errors must prevent a generic commit");
        std::fs::remove_dir(&proof).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn source_origins_preserve_parentheses_and_reject_truncated_or_invalid_prefixes() {
        let archive = "lib(α).a";
        let key = format!("{archive}(m(extra).o)");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(archive.len() as u32).to_le_bytes());
        bytes.extend_from_slice(key.as_bytes());
        let sources = decode_sources(&bytes).unwrap();
        assert_eq!(&sources[0].key[..sources[0].archive], archive);
        assert_eq!(&sources[0].key[sources[0].archive + 1..sources[0].key.len() - 1], "m(extra).o");
        for len in 1..bytes.len() {
            assert!(decode_sources(&bytes[..len]).is_err());
        }
        for invalid in [key.len() + 1, 5] {
            bytes[4..8].copy_from_slice(&(invalid as u32).to_le_bytes());
            assert!(decode_sources(&bytes).is_err());
        }
    }

    fn object() -> Vec<u8> {
        let mut data = vec![0; 512];
        data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[40..48].copy_from_slice(&64u64.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        data[60..62].copy_from_slice(&5u16.to_le_bytes());
        data[62..64].copy_from_slice(&4u16.to_le_bytes());
        let names = b"\0.ctf\0.symtab\0.strtab\0.shstrtab\0";
        let sections = [
            Section::default(),
            Section { name: 1, kind: 1, offset: 384, size: 4, ..Section::default() },
            Section { name: 6, kind: 2, offset: 392, size: 24, link: 3, entsize: 24, ..Section::default() },
            Section { name: 14, kind: 3, offset: 416, size: 4, ..Section::default() },
            Section { name: 22, kind: 3, offset: 424, size: names.len() as u64, ..Section::default() },
        ];
        for (i, section) in sections.into_iter().enumerate() {
            data[64 + i * 64..128 + i * 64].copy_from_slice(&section.encode());
        }
        data[384..388].copy_from_slice(b"ctf!");
        data[416..420].copy_from_slice(b"\0gx\0");
        data[424..424 + names.len()].copy_from_slice(names);
        data
    }

    #[test]
    fn raw_context_borrows_bounded_tables_and_declines_compression_or_bad_links() {
        let mut bytes = object();
        let raw = raw_metadata("x.o", &bytes).unwrap();
        assert_eq!(raw.ctf, Some(b"ctf!".as_slice()));
        assert_eq!(raw.elf_strings, b"\0gx\0");
        bytes[136..144].copy_from_slice(&bald_elf_types::SHF_COMPRESSED.to_le_bytes());
        assert!(raw_metadata("x.o", &bytes).is_none());
        bytes[136..144].fill(0);
        bytes[232..236].copy_from_slice(&99u32.to_le_bytes());
        assert!(raw_metadata("x.o", &bytes).is_none());
        bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
        bytes[280..288].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(raw_metadata("x.o", &bytes).is_none());
    }
}
