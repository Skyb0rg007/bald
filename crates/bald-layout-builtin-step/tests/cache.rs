//! Retained step keys and twelve-word state compatibility.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_args_elf::Magic;
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_layout_builtin_step::{Step, place};
use bald_layout_merge_types::OutputSection;
use bald_relink_reuse::{Key, Session};
use std::{path::Path, sync::Arc};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache =
        open_for_output(&storage, &CacheMode::Path(path.to_owned()), &path.with_extension("out"), 1, 1, 0, true)
            .unwrap();
    Session::open_proven(CacheHandles::new(Some(&cache)).commit().read(), "elf-step-bench").unwrap()
}
fn section() -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: Box::default(),
        flags: SHF_ALLOC,
        sh_type: SHT_PROGBITS,
        script_command: None,
        align: 16,
        size: 35,
        entsize: 0,
        addr: 91,
        lma: Lma::new(92),
        offset: FileOffset::new(93),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: false,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
fn snapshot(s: &Step<'_>) -> [u64; 12] {
    [
        s.section.addr,
        s.section.lma.get(),
        s.section.offset.get(),
        *s.address,
        *s.offset,
        s.relro_start.unwrap_or(0),
        u64::from(s.relro_start.is_some()),
        *s.relro_end,
        u64::from(*s.previous_relro),
        u64::from(*s.wrote_writable),
        s.tbss_cursor.unwrap_or(0),
        u64::from(s.tbss_cursor.is_some()),
    ]
}
fn versioned_key(s: &Step<'_>, version: &[u8]) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(version);
    k.bytes(format!("{:?}", s.magic).as_bytes());
    for n in [
        s.page,
        u64::from(s.relro),
        s.segment_address,
        s.segment_offset,
        s.section.flags,
        u64::from(s.section.sh_type),
        s.section.align,
        s.section.size,
    ] {
        k.word(n);
    }
    for n in &snapshot(s)[3..] {
        k.word(*n);
    }
    k.finish()
}

fn run(
    magic: Magic,
    reuse: Option<&Session>,
    change: usize,
    align: u64,
    size: u64,
) -> (Option<()>, [u64; 12], [u8; 16]) {
    let mut section = section();
    section.align = align;
    section.size = size;
    let (mut address, mut offset) = (0x401003, 0x1003);
    let (mut start, mut end, mut previous, mut wrote, mut tls) = (None, 0, false, false, None);
    let mut step = Step {
        section: &mut section,
        magic,
        page: 0x1000,
        relro: false,
        segment_address: 0x401000,
        segment_offset: 0x1000,
        address: &mut address,
        offset: &mut offset,
        relro_start: &mut start,
        relro_end: &mut end,
        previous_relro: &mut previous,
        wrote_writable: &mut wrote,
        tbss_cursor: &mut tls,
    };
    // Mutate every encoded dependency independently; initial section outputs
    // are deliberately excluded from the cache key.
    match change {
        1 => step.page *= 2,
        2 => step.relro = true,
        3 => step.segment_address -= 16,
        4 => step.segment_offset += 16,
        5 => step.section.flags |= SHF_WRITE,
        6 => step.section.sh_type = SHT_NOBITS,
        7 => step.section.align *= 2,
        8 => step.section.size += 1,
        9 => *step.address += 1,
        10 => *step.offset += 1,
        11 => *step.relro_start = Some(0),
        12 => *step.relro_end = 1,
        13 => *step.previous_relro = true,
        14 => *step.wrote_writable = true,
        15 => *step.tbss_cursor = Some(0),
        _ => {}
    }
    let key = versioned_key(&step, b"elf-address-step-v6");
    if change == 99 {
        return (Some(()), snapshot(&step), versioned_key(&step, b"elf-address-step-v5"));
    }
    let result = place(
        Step {
            section: step.section,
            magic: step.magic,
            page: step.page,
            relro: step.relro,
            segment_address: step.segment_address,
            segment_offset: step.segment_offset,
            address: step.address,
            offset: step.offset,
            relro_start: step.relro_start,
            relro_end: step.relro_end,
            previous_relro: step.previous_relro,
            wrote_writable: step.wrote_writable,
            tbss_cursor: step.tbss_cursor,
        },
        reuse,
    );
    (result, snapshot(&step), key)
}
#[test]
fn versioned_keys_replay_all_words_and_dependency_changes_miss() {
    let temp = tempfile::tempdir().unwrap();
    // Noncanonical true words also retain the original boolean normalization.
    let saved = [71, 72, 73, 74, 75, 0, 6, 77, 8, 9, 0, 11];
    let normalized = [71, 72, 73, 74, 75, 0, 1, 77, 1, 1, 0, 1];
    let bytes = saved.map(u64::to_le_bytes);
    for (i, magic) in [Magic::Normal, Magic::NMagic, Magic::OMagic].into_iter().enumerate() {
        let path = temp.path().join(format!("cache{i}"));
        let key = run(magic, None, 0, 16, 35).2;
        let cold = session(&path);
        cold.record(key, bytes.as_flattened());
        cold.save();
        let warm = session(&path);
        assert!(warm.warm);
        assert_eq!(run(magic, Some(&warm), 0, 16, 35).1, normalized);
        assert_eq!(warm.recorded(key).unwrap().as_ref(), bytes.as_flattened());
        for change in 1..=15 {
            let expected = run(magic, None, change, 16, 35);
            assert_ne!(expected.2, key);
            assert_eq!(run(magic, Some(&warm), change, 16, 35), expected);
        }
        let other = if magic == Magic::Normal { Magic::NMagic } else { Magic::Normal };
        assert_eq!(run(other, Some(&warm), 0, 16, 35), run(other, None, 0, 16, 35));
    }
}
#[test]
fn wrong_payload_lengths_fall_back_and_errors_do_not_record() {
    let temp = tempfile::tempdir().unwrap();
    for length in [0, 8, 95, 97, 104] {
        for (align, size) in [(16, 35), (3, 35), (16, u64::MAX)] {
            let path = temp.path().join(format!("{length}-{align}-{size}"));
            let expected = run(Magic::Normal, None, 0, align, size);
            let cold = session(&path);
            cold.record(expected.2, &vec![0; length]);
            cold.save();
            let warm = session(&path);
            assert_eq!(warm.warm, length != 0);
            assert_eq!(run(Magic::Normal, Some(&warm), 0, align, size), expected);
            let recorded = warm.recorded(expected.2);
            if expected.0.is_some() {
                assert_eq!(recorded.unwrap().as_ref(), expected.1.map(u64::to_le_bytes).as_flattened());
            } else {
                assert!(recorded.is_none());
            }
        }
    }
}

#[test]
fn previous_step_version_cannot_restore_obsolete_file_gap_geometry() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("obsolete-v5");
    let old_key = run(Magic::NMagic, None, 99, 16, 35).2;
    let expected = run(Magic::NMagic, None, 0, 16, 35);
    assert_ne!(old_key, expected.2);
    let cold = session(&path);
    cold.record(old_key, [u64::MAX; 12].map(u64::to_le_bytes).as_flattened());
    cold.save();
    let warm = session(&path);
    assert_eq!(run(Magic::NMagic, Some(&warm), 0, 16, 35), expected);
}
