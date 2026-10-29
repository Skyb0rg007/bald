use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Sym;
use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileId, InputSectionId, SectionId};
use bald_layout_merge_types::{FragMap, MergeFrag, OutputSection, OutputSectionId};
use bald_layout_placement::{MERGE_SEC, Placement};
use bald_output_apply_merge::{MergeLayout, MergeState};
use bald_output_apply_types::{Job, OutputRange};

fn exercise<const PREPARED: bool>(base: u64, shift: u32) {
    let storage = LinkStorage::new();
    // A minimal ELF container; only the test's symbol table is used below.
    let mut bytes = vec![0; 128];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 1)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    let symbols = [(1, 0), (1, 8), (2, 0)].map(|(section, value)| Sym {
        st_name: 0,
        st_info: 3,
        st_other: 0,
        st_shndx: section,
        st_value: value,
        st_size: 0,
    });
    let obj = parse_object(&storage, "cache.o", &bytes).unwrap();
    obj.symbols = &symbols;
    let fragments = [(0, 10), (8, 30), (0, 80), (8, 90)].map(|(input, output)| MergeFrag {
        discarded: false,
        in_off: input,
        out_off: output + shift,
        len: 8,
        owned: true,
        shard: 0,
    });
    let maps = [
        FragMap::new(
            &storage,
            OutputSectionId::from_u32(0),
            &fragments[..2],
            false,
        ),
        FragMap::new(
            &storage,
            OutputSectionId::from_u32(0),
            &fragments[2..],
            true,
        ),
    ];
    let mut placements = [
        Placement {
            out_sec: MERGE_SEC,
            offset: 0,
        },
        Placement {
            out_sec: MERGE_SEC,
            offset: 0,
        },
        Placement {
            out_sec: MERGE_SEC,
            offset: 1,
        },
    ];
    let placements = [&mut placements[..]];
    let sections = [OutputSection {
        mbind_node: 0,
        name: b".debug_str".to_vec().into_boxed_slice(),
        flags: 0,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 128,
        entsize: 1,
        addr: base,
        lma: Lma::new(base),
        offset: FileOffset::new(0),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::MERGED,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }];
    let layout = MergeLayout {
        tombstone: None,
        resolution: None,
        files: &[],
        placements: &placements,
        merge: &maps,
        outsecs: &sections,
    };
    let job = Job {
        section: InputSectionId::new(FileId::from_u32(0), SectionId::from_u32(0)),
        // SAFETY: an empty range is within this test's empty output image.
        output: unsafe { OutputRange::new_unchecked(0, 0) },
        addr: 0,
    };
    let mut state = MergeState::<PREPARED>::new(&job, obj, &layout);
    for _ in 0..2 {
        for (symbol, addend, expected) in [
            (0, 0, 10),
            (0, 9, 31),
            (1, 1, 31),
            (1, -1, 17),
            (2, 1, 81),
            (2, 9, 91),
            (0, 1, 11),
            (0, 16, 38),
        ] {
            // SAFETY: every test symbol has a valid merge-section placement.
            assert_eq!(
                unsafe { state.resolve(&job, obj, &layout, symbol, addend) }.unwrap(),
                base + u64::from(shift) + expected
            );
        }
        // Errors must not publish a memo value, including the zero-key sentinel.
        for addend in [-1, 17, i64::MAX] {
            // SAFETY: symbol zero has a valid merge-section placement.
            assert!(unsafe { state.resolve(&job, obj, &layout, 0, addend) }.is_err());
        }
    }
}

#[test]
fn ordinary_cache_preserves_symbol_and_section_identity() {
    for generation in 0..16 {
        exercise::<false>(0x1000 + generation * 4096, generation as u32 * 13);
    }
}

#[test]
fn prepared_cache_preserves_symbol_and_section_identity() {
    for generation in 0..16 {
        exercise::<true>(0x1000 + generation * 4096, generation as u32 * 13);
    }
}
