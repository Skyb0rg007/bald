use super::*;
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoSection, parse_bytes};
use bald_macho_types::{
    CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_SECT, Nlist64, RelocationInfo,
};

#[test]
fn reached_names_expand_once_without_consuming_unreached_names() {
    let mut data = [0u8; 64];
    data[..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    data[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    data[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
    let strings = b"\0shared\0unused\0entry\0";
    data[32..32 + strings.len()].copy_from_slice(strings);
    let mut object = parse_bytes("shared-definitions.o".into(), &data).unwrap();
    object.strtab_off = 32;
    object.strtab_len = strings.len();
    object.sections = (0..6)
        .map(|index| MachoSection {
            input_section: InputSectionId::from_usize_unchecked(index),
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            addr: 0,
            size: 4,
            offset: 0,
            align_pow2: 2,
            flags: 0,
            relocs: vec![],
            rewritten: None,
        })
        .collect();
    object.symbols = [(1, 0), (1, 3), (1, 4), (15, 2), (8, 6)]
        .into_iter()
        .map(|(n_strx, n_sect)| Nlist64 {
            n_strx,
            n_type: N_EXT | if n_sect == 0 { 0 } else { N_SECT },
            n_sect,
            n_desc: 0,
            n_value: 0,
        })
        .collect();
    object.sym_sect = [0, 3, 2, 1, 5]
        .map(InputSectionId::from_usize_unchecked)
        .to_vec();
    let named = |symbol: u32| RelocationInfo {
        r_address: 0,
        r_info: (1 << 27) | symbol,
    };
    let local = |ordinal| RelocationInfo {
        r_address: 0,
        r_info: ordinal,
    };
    // The first section is dead. Its references must neither keep their
    // targets alive nor consume the shared name before a live reference.
    object.sections[0].relocs = vec![named(0), named(4)];
    object.sections[1].relocs = vec![named(0), named(0), local(5)];
    object.sections[3].relocs = vec![local(2)]; // cycle back to the entry
    object.sections[4].relocs = vec![named(0)]; // same name, another source
    // Symbol indices are object-local: index zero names "shared" above
    // but "unused" here. Only the second section shares a live name.
    let mut other = parse_bytes("other-definitions.o".into(), &data).unwrap();
    other.strtab_off = 32;
    other.strtab_len = strings.len();
    other.sections = (0..2)
        .map(|index| MachoSection {
            input_section: InputSectionId::from_usize_unchecked(index),
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            addr: 0,
            size: 4,
            offset: 0,
            align_pow2: 2,
            flags: 0,
            relocs: vec![],
            rewritten: None,
        })
        .collect();
    other.symbols = vec![object.symbols[4], object.symbols[1]];
    other.symbols[0].n_sect = 1;
    other.symbols[1].n_sect = 2;
    other.sym_sect = [0, 1].map(InputSectionId::from_usize_unchecked).to_vec();
    let objects = [object, other];
    let (mut names, object_names) = index_names(&objects);
    // The shared index also contains names with no object definition,
    // such as dylib exports. They must not introduce any roots.
    names.intern_unchecked(b"imported_only");
    for root in [b"entry".as_slice(), b"shared".as_slice()] {
        let definitions = graph::definitions(&objects, &object_names, names.len());
        let (roots, _) = roots::collect(
            &objects,
            &[root],
            roots::Globals {
                all: false,
                exported: None,
            },
            &definitions,
            &names,
            &object_names,
        );
        let edges = graph::unwind_edges(&objects);
        let taken = not_taken(names.len());
        let taker = graph::Taken {
            definitions: &definitions,
            taken: Some(&taken),
        };
        let live = reachable(&objects, &object_names, &taker, &edges, roots, false);
        // "shared" is defined in sections 3 and 2 here and once in the
        // other object; only the definition resolution chooses, the
        // first (section 3), is reached through the name.
        for (section, expected) in [false, true, false, true, true, false]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                live.get(AtomId::from_indices_unchecked(0, section)),
                Some(expected)
            );
        }
        let taken_name =
            |name: &[u8]| taken[names.find(name).unwrap().index()].load(Ordering::Relaxed);
        assert!(taken_name(b"shared"));
        assert!(!taken_name(b"unused"));
        assert_eq!(live.sections[1], [false, false]);
    }
    let live = compute(&objects, &[], false);
    assert!(live.sections.iter().flatten().all(|&value| !value));
    let live = compute_with_edges(
        &objects,
        &[b"imported_only"],
        false,
        (&names, &object_names),
        unwind_edges(&objects),
        false,
    );
    assert!(live.sections.iter().flatten().all(|&value| !value));
}
