//! Rebuilding `.reloc` and `.pdata` around a patch's changed ranges.

/// The base relocations in `table`: (site RVA, IMAGE_REL_BASED_* kind),
/// without the ABSOLUTE padding entries.
pub fn parse_relocs(table: &[u8]) -> Option<Vec<(u64, u16)>> {
    let mut sites = Vec::new();
    let mut at = 0;
    while at + 8 <= table.len() {
        let page = u32::from_le_bytes(table[at..at + 4].try_into().ok()?);
        let size = u32::from_le_bytes(table[at + 4..at + 8].try_into().ok()?) as usize;
        if size < 8 || at + size > table.len() {
            return None;
        }
        for entry in table[at + 8..at + size].as_chunks::<2>().0 {
            let entry = u16::from_le_bytes(*entry);
            if entry >> 12 != 0 {
                sites.push((u64::from(page) + u64::from(entry & 0xfff), entry >> 12));
            }
        }
        at += size;
    }
    Some(sites)
}

/// Whether `rva` lies in one of the sorted, disjoint `ranges`.
pub fn in_ranges(ranges: &[(u64, u64)], rva: u64) -> bool {
    let at = ranges.partition_point(|range| range.1 <= rva);
    ranges.get(at).is_some_and(|range| range.0 <= rva)
}

/// `old` less the sites in `removed`, plus `added`, encoded as `.reloc`.
pub fn rebuild_relocs(
    old: &[(u64, u16)],
    removed: &[(u64, u64)],
    added: &[(u64, u16)],
) -> Option<Vec<u8>> {
    let mut sites: Vec<_> = old
        .iter()
        .copied()
        .filter(|&(rva, _)| !in_ranges(removed, rva))
        .chain(added.iter().copied())
        .collect();
    sites.sort_unstable();
    sites.dedup();
    bald_pe_write_reloc::build_reloc(&sites).ok()
}

/// The sorted exception table after a patch: `old`'s records whose function
/// lies outside `removed`, plus `added`. `width` is 12 (x64) or 8 (ARM64).
pub fn rebuild_pdata(
    old: &[u8],
    width: usize,
    removed: &[(u64, u64)],
    added: &[u8],
) -> Option<Vec<u8>> {
    if !old.len().is_multiple_of(width) || !added.len().is_multiple_of(width) {
        return None;
    }
    let begin = |record: &[u8]| u64::from(u32::from_le_bytes(record[..4].try_into().unwrap()));
    let mut records: Vec<&[u8]> = old
        .chunks_exact(width)
        .filter(|record| !in_ranges(removed, begin(record)))
        .chain(added.chunks_exact(width))
        .collect();
    records.sort_by_key(|record| begin(record));
    Some(records.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relocs_round_trip_and_drop_ranges() {
        let sites = vec![(0x1008, 10), (0x1010, 10), (0x3000, 10)];
        let table = bald_pe_write_reloc::build_reloc(&sites).unwrap();
        assert_eq!(parse_relocs(&table).unwrap(), sites);
        let rebuilt = rebuild_relocs(&sites, &[(0x1000, 0x100c)], &[(0x2000, 10)]).unwrap();
        assert_eq!(
            parse_relocs(&rebuilt).unwrap(),
            vec![(0x1010, 10), (0x2000, 10), (0x3000, 10)]
        );
    }

    #[test]
    fn pdata_keeps_order_and_replaces_ranges() {
        let record = |begin: u32| {
            let mut r = begin.to_le_bytes().to_vec();
            r.extend_from_slice(&(begin + 8).to_le_bytes());
            r.extend_from_slice(&0u32.to_le_bytes());
            r
        };
        let old = [record(0x1000), record(0x2000), record(0x3000)].concat();
        let new = rebuild_pdata(&old, 12, &[(0x2000, 0x2100)], &record(0x9000)).unwrap();
        assert_eq!(
            new,
            [record(0x1000), record(0x3000), record(0x9000)].concat()
        );
    }
}
