//! Whole ELF placement steps; cache construction and validation are untimed.
use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_args_elf::Magic;
use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_layout_builtin_step::{Step, place};
use bald_layout_merge_types::OutputSection;
use bald_relink_reuse::{Key, Session};
use std::{hint::black_box, path::Path, sync::Arc, time::Instant};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "elf-step-bench",
    )
    .unwrap()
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
fn legacy_key(s: &Step<'_>) -> [u8; 16] {
    let mut k = Key::default();
    k.bytes(b"elf-address-step-v3");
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
pub fn run() {
    let args: Vec<_> = std::env::args().filter(|s| s != "--bench").collect();
    let case = &args[1];
    let parts: Vec<_> = case.split('-').collect();
    let iterations: usize = args[2].parse().unwrap();
    let magic = match parts[0] {
        "normal" => Magic::Normal,
        "nmagic" => Magic::NMagic,
        _ => Magic::OMagic,
    };
    let mut section = section();
    let (mut address, mut offset) = (0x401003, 0x1003);
    let (mut relro_start, mut relro_end) = (None, 0);
    let (mut previous_relro, mut wrote_writable, mut tbss_cursor) = (false, false, None);
    let relro = matches!(parts[1], "relro" | "emptyrelro");
    match parts[1] {
        "write" => section.flags |= SHF_WRITE,
        "bss" => section.sh_type = SHT_NOBITS,
        "tls" | "tlsnext" => {
            section.flags |= SHF_TLS;
            section.sh_type = SHT_NOBITS;
            if parts[1] == "tlsnext" {
                tbss_cursor = Some(0x401060);
            }
        }
        "relro" | "emptyrelro" | "exitrelro" => {
            relro_start = Some(0x401000);
            relro_end = address;
            previous_relro = true;
            if parts[1] == "emptyrelro" {
                section.size = 0;
            }
        }
        "large" => {
            section.align = 0x10000;
            section.size = 0x100000;
        }
        "badalign" => section.align = 3,
        "overflow" => section.size = u64::MAX,
        _ => {}
    }
    let s = Step {
        section: &mut section,
        magic,
        page: 0x1000,
        relro,
        segment_address: 0x401000,
        segment_offset: 0x1000,
        address: &mut address,
        offset: &mut offset,
        relro_start: &mut relro_start,
        relro_end: &mut relro_end,
        previous_relro: &mut previous_relro,
        wrote_writable: &mut wrote_writable,
        tbss_cursor: &mut tbss_cursor,
    };
    let initial = snapshot(&s);
    let key = legacy_key(&s);
    let mut call = |reuse| {
        s.section.addr = initial[0];
        s.section.lma = Lma::new(initial[1]);
        s.section.offset = FileOffset::new(initial[2]);
        *s.address = initial[3];
        *s.offset = initial[4];
        *s.relro_start = (initial[6] != 0).then_some(initial[5]);
        *s.relro_end = initial[7];
        *s.previous_relro = initial[8] != 0;
        *s.wrote_writable = initial[9] != 0;
        *s.tbss_cursor = (initial[11] != 0).then_some(initial[10]);
        let result = place(
            Step {
                section: black_box(s.section),
                magic: black_box(s.magic),
                page: s.page,
                relro: s.relro,
                segment_address: s.segment_address,
                segment_offset: s.segment_offset,
                address: s.address,
                offset: s.offset,
                relro_start: s.relro_start,
                relro_end: s.relro_end,
                previous_relro: s.previous_relro,
                wrote_writable: s.wrote_writable,
                tbss_cursor: s.tbss_cursor,
            },
            black_box(reuse),
        );
        (result, snapshot(&s))
    };
    let expected = call(None);
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cold = session(&path);
    if matches!(parts[2], "hit" | "bad") {
        let bytes = if parts[2] == "hit" {
            assert!(expected.0.is_some());
            expected.1.into_iter().flat_map(u64::to_le_bytes).collect()
        } else {
            vec![0; 95]
        };
        cold.record(key, &bytes);
        cold.save();
    }
    let warm = session(&path);
    assert_eq!(warm.warm, matches!(parts[2], "hit" | "bad"));
    let reuse = match parts[2] {
        "none" => None,
        "miss" => Some(cold.as_ref()),
        _ => Some(warm.as_ref()),
    };
    assert_eq!(call(reuse), expected);
    let begin = Instant::now();
    for _ in 0..iterations {
        black_box(call(reuse));
    }
    let ns = begin.elapsed().as_nanos();
    assert_eq!(call(reuse), expected);
    if let Some(reuse) = reuse {
        let recorded = reuse.recorded(key);
        if expected.0.is_some() {
            assert_eq!(
                recorded.unwrap().as_ref(),
                expected.1.map(u64::to_le_bytes).as_flattened()
            );
        } else {
            assert!(recorded.is_none());
        }
    }
    let hash = expected
        .1
        .into_iter()
        .chain([u64::from(expected.0.is_some())])
        .fold(0u64, |h, n| h.wrapping_mul(31).wrapping_add(n));
    println!(
        "{{\"case\":\"{case}\",\"iterations\":{iterations},\"ns\":{ns},\"fingerprint\":{hash}}}"
    );
}
