use bald_binary_read::{read_u32_le, read_u64_le};
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_PROGBITS, SHT_REL, SHT_RELA,
};
use bald_elf64_view::Elf64View;
use bald_input_cache_types::SectionCopyRecord;
use bald_input_fingerprint::probe_hash;
use std::ops::Range;

pub struct Copy {
    pub source: Range<usize>,
    pub output: u64,
}
pub struct Shape {
    pub hash: u64,
    pub copies: Vec<Copy>,
}

/// Commit every structural byte, including explicit RELA addends, while
/// masking the placed data. Window derivation is deferred until an edit.
/// A patch accepts only RELA kinds that overwrite their entire field, so the
/// old raw contents of those fields never contribute to the linked output.
pub fn fingerprint(data: &[u8], jobs: &[SectionCopyRecord]) -> Option<u64> {
    let ranges = placed_data(data, jobs)?;
    Some(hash_ranges(data, &ranges))
}
fn hash_ranges(data: &[u8], ranges: &[(Range<usize>, &SectionCopyRecord)]) -> u64 {
    let mut masked = data.to_vec();
    for (range, _) in ranges {
        masked[range.clone()].fill(0);
    }
    probe_hash(&masked)
}
fn placed_data<'a>(
    data: &[u8],
    jobs: &'a [SectionCopyRecord],
) -> Option<Vec<(Range<usize>, &'a SectionCopyRecord)>> {
    let view = Elf64View::parse(data).ok()?;
    if view.machine() != 62
        || data.get(16..18)? != [1, 0]
        || data.len() > 4 << 20
        || view.section_count() > 4096
        || jobs.len() > 256
    {
        return None;
    }
    let mut ranges: Vec<(Range<usize>, &SectionCopyRecord)> = Vec::new();
    for job in jobs {
        let section = view.section(job.section.index())?;
        let name = view.section_name(section)?;
        if section.section_type() != SHT_PROGBITS
            || section.flags() & (SHF_ALLOC | SHF_WRITE) != SHF_ALLOC | SHF_WRITE
            || section.flags()
                & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS | bald_elf_types::SHF_COMPRESSED)
                != 0
            || !(name == b".data" || name.starts_with(b".data."))
        {
            continue;
        }
        let bytes = isolated_data(view, data, job.section.index())?;
        if section.size() != job.size
            || ranges
                .iter()
                .any(|(r, _)| r.start < bytes.end && bytes.start < r.end)
        {
            return None;
        }
        ranges.push((bytes, job));
    }
    Some(ranges)
}

/// Derive only on edits. Preserve all applied relocation windows and copy raw
/// gaps; changed relocation records or explicit addends cannot match the hash.
pub fn build(data: &[u8], jobs: &[SectionCopyRecord]) -> Option<Shape> {
    let ranges = placed_data(data, jobs)?;
    let hash = hash_ranges(data, &ranges);
    let view = Elf64View::parse(data).ok()?;
    let mut copies = Vec::new();
    for (bytes, job) in ranges {
        let mut windows = Vec::new();
        for reloc in view
            .sections()
            .filter(|s| s.info() as usize == job.section.index())
        {
            match reloc.section_type() {
                SHT_REL => return None,
                SHT_RELA => {
                    let entries = data.get(reloc.file_range(data.len())?)?;
                    if entries.len() % 24 != 0 {
                        return None;
                    }
                    for entry in entries.as_chunks::<24>().0 {
                        let start = usize::try_from(read_u64_le(entry, 0)?).ok()?;
                        let width = match read_u32_le(entry, 8)? {
                            0 => continue,
                            1 | 24 => 8,
                            2 | 10 | 11 => 4,
                            _ => return None,
                        };
                        let end = start.checked_add(width)?;
                        if end > bytes.len() {
                            return None;
                        }
                        windows.push(start..end);
                    }
                }
                _ => {}
            }
        }
        windows.sort_unstable_by_key(|r| r.start);
        let mut at = 0;
        for w in windows
            .into_iter()
            .chain(std::iter::once(bytes.len()..bytes.len()))
        {
            if w.start > at {
                copies.push(Copy {
                    source: bytes.start.checked_add(at)?..bytes.start.checked_add(w.start)?,
                    output: job.output_offset.checked_add(at as u64)?,
                });
            }
            at = at.max(w.end);
        }
    }
    Some(Shape { hash, copies })
}

pub fn static_image(data: &[u8]) -> bool {
    let check = || -> Option<()> {
        let view = Elf64View::parse(data).ok()?;
        if view.machine() != 62 || data.get(16..18)? != [2, 0] || view.section_count() > 4096 {
            return None;
        }
        let at = usize::try_from(read_u64_le(data, 32)?).ok()?;
        let count = usize::from(u16::from_le_bytes(data.get(56..58)?.try_into().ok()?));
        if !(1..=4096).contains(&count) || data.get(54..56)? != [56, 0] {
            return None;
        }
        for record in data
            .get(at..at.checked_add(count.checked_mul(56)?)?)?
            .as_chunks::<56>()
            .0
        {
            if matches!(read_u32_le(record, 0)?, 2 | 3 | 7) {
                return None;
            }
        }
        if view.sections().any(|s| s.section_type() == 11) {
            return None;
        }
        Some(())
    };
    check().is_some()
}

/// A raw data section must not alias code, headers, tables, or another copied
/// section. Otherwise masking its bytes could hide a structural input change,
/// or patching it could overwrite output metadata written after section copies.
pub fn isolated_data(view: Elf64View<'_>, data: &[u8], index: usize) -> Option<Range<usize>> {
    let section = view.section(index)?;
    let name = view.section_name(section)?;
    if section.section_type() != SHT_PROGBITS
        || section.flags() & (SHF_ALLOC | SHF_WRITE) != SHF_ALLOC | SHF_WRITE
        || section.flags() & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS | bald_elf_types::SHF_COMPRESSED)
            != 0
        || !(name == b".data" || name.starts_with(b".data."))
    {
        return None;
    }
    let range = section.file_range(data.len())?;
    if range.is_empty() {
        return None;
    }
    let overlaps = |r: &Range<usize>| !r.is_empty() && r.start < range.end && range.start < r.end;
    let table = view.section_table_offset()
        ..view
            .section_table_offset()
            .checked_add(view.section_table_bytes().len())?;
    if range.start < 64 || overlaps(&table) {
        return None;
    }
    let phoff = usize::try_from(read_u64_le(data, 32)?).ok()?;
    let phnum = usize::from(u16::from_le_bytes(data.get(56..58)?.try_into().ok()?));
    let phsize = usize::from(u16::from_le_bytes(data.get(54..56)?.try_into().ok()?));
    if overlaps(&(phoff..phoff.checked_add(phnum.checked_mul(phsize)?)?)) {
        return None;
    }
    for (other, header) in view.sections().enumerate() {
        if other != index
            && !matches!(
                header.section_type(),
                bald_elf_types::SHT_NOBITS | bald_elf_types::SHT_NULL
            )
            && overlaps(&header.file_range(data.len())?)
        {
            return None;
        }
    }
    Some(range)
}
