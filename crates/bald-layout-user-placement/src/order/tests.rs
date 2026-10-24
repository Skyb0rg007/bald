use super::*;

fn signature(segments: Vec<Segment>) -> Vec<[u64; 9]> {
    segments
        .into_iter()
        .map(|s| {
            [
                u64::from(s.flags),
                s.first as u64,
                s.last as u64,
                s.vaddr,
                s.paddr,
                s.offset,
                s.filesz,
                s.memsz,
                s.align,
            ]
        })
        .collect()
}

#[test]
fn streaming_matches_collected_for_segment_boundaries() {
    // Exhaust short sequences, including headers, holes, empty sections,
    // repeated permissions, NOBITS and TLS BSS before/between/after data.
    for len in 0..=5 {
        for mut pattern in 0usize..8usize.pow(len) {
            let mut items = Vec::new();
            let mut positions = FxHashMap::default();
            for i in 0..len as usize {
                let kind = pattern % 8;
                pattern /= 8;
                let id = OutputSectionId::from_usize_unchecked(i);
                positions.insert(id, i + 3);
                items.push(Item {
                    section: (kind != 7).then_some(id),
                    addr: 0x400000 + i as u64 * 32,
                    size: if kind == 6 { 0 } else { 16 },
                    align: 16,
                    nobits: matches!(kind, 2..=4),
                    tbss: kind == 3,
                    flags: if matches!(kind, 1 | 4) {
                        PF_R | PF_X
                    } else {
                        PF_R
                    },
                    offset: 0x1000 + i as u64 * 32 + if kind == 5 { 16 } else { 0 },
                });
            }
            assert_eq!(
                signature(load_segments(&items, 4096, &positions)),
                signature(collected_segments(&items, 4096, &positions))
            );
        }
    }
}

#[test]
fn tls_bss_does_not_split_a_load_or_extend_its_range() {
    let positions = (0..5)
        .map(|i| (OutputSectionId::from_usize_unchecked(i), i))
        .collect();
    let items: Vec<_> = (0..5)
        .map(|i| Item {
            section: Some(OutputSectionId::from_usize_unchecked(i)),
            addr: 0x400000 + i as u64 * 16,
            size: 16,
            align: 16,
            nobits: matches!(i, 0 | 2 | 3 | 4),
            tbss: matches!(i, 0 | 2 | 4),
            flags: PF_R,
            offset: 0x1000 + i as u64 * 16,
        })
        .collect();
    assert_eq!(
        signature(load_segments(&items, 4096, &positions)),
        vec![[u64::from(PF_R), 1, 3, 0x400010, 0x400010, 0x1010, 16, 48, 0]]
    );
}

// Frozen pre-optimization algorithm: differential oracle for the streaming
// iterator's consumption at every file-backed/NOBITS/permission boundary.
fn collected_segments(
    items: &[Item],
    page: u64,
    positions: &FxHashMap<OutputSectionId, usize>,
) -> Vec<Segment> {
    let items: Vec<&Item> = items.iter().filter(|item| !item.tbss).collect();
    let pos = |item: &Item| item.section.map_or(0, |id| positions[&id]);
    let mut segments = Vec::new();
    let mut i = 0;
    while i < items.len() {
        let first = items[i];
        i += 1;
        let mut seg = Segment {
            flags: first.flags,
            first: pos(first),
            last: pos(first),
            vaddr: first.addr,
            paddr: first.addr,
            offset: if first.nobits {
                first.addr % page
            } else {
                first.offset
            },
            filesz: if first.nobits { 0 } else { first.size },
            memsz: first.size,
            align: 0,
        };
        // A segment holding only the headers covers no section; its range
        // of the order is never read.
        let mut placed_section = first.section.is_some();
        let mut append = |seg: &mut Segment, item: &Item| {
            seg.memsz = item.addr + item.size - seg.vaddr;
            if !item.nobits {
                seg.filesz = seg.memsz;
            }
            if item.section.is_some() {
                if !placed_section {
                    seg.first = pos(item);
                    placed_section = true;
                }
                seg.last = pos(item);
            }
        };
        if !first.nobits {
            while let Some(item) = items.get(i)
                && !item.nobits
                && item.flags == first.flags
                && item.offset.wrapping_sub(first.offset) == item.addr - first.addr
            {
                append(&mut seg, item);
                i += 1;
            }
        }
        while let Some(item) = items.get(i)
            && item.nobits
            && item.flags == first.flags
        {
            append(&mut seg, item);
            i += 1;
        }
        segments.push(seg);
    }
    segments
}
