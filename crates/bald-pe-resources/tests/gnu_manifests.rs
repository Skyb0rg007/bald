use bald_args_pe::PeArgs;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;
fn put16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}
fn manifest(payload: u8) -> Vec<u8> {
    let mut bytes = vec![0; 68];
    for at in [0, 32] {
        bytes[at + 4..at + 8].copy_from_slice(&32u32.to_le_bytes());
        put16(&mut bytes, at + 8, 0xffff);
        put16(&mut bytes, at + 12, 0xffff);
    }
    bytes[32..36].copy_from_slice(&1u32.to_le_bytes());
    put16(&mut bytes, 42, 24);
    put16(&mut bytes, 46, 1);
    put16(&mut bytes, 52, 0x30);
    bytes[64] = payload;
    bytes
}
#[test]
fn gnu_default_manifest_yields_to_localized() {
    for machine in [0x14c, 0x8664] {
        for languages in [
            vec![0, 0],
            vec![0, 0x409],
            vec![0x409, 0],
            vec![0, 0, 0x409],
        ] {
            let inputs: Vec<_> = languages
                .iter()
                .enumerate()
                .map(|(i, lang)| {
                    let mut res = manifest(b'A' + i as u8);
                    put16(&mut res, 54, *lang);
                    res
                })
                .collect();
            let mut duplicates = Vec::new();
            let dir = tempfile::tempdir().unwrap();
            let files: Vec<_> = inputs
                .iter()
                .enumerate()
                .map(|(i, data)| {
                    let path = dir.path().join(format!("{i}.res"));
                    std::fs::write(&path, data).unwrap();
                    path
                })
                .collect();
            let bytes = build(
                &files,
                &mut [],
                &PeArgs::default(),
                machine,
                (false, false),
                CacheRecorder::default(),
                &mut duplicates,
            )
            .unwrap()
            .unwrap();
            assert!(duplicates.is_empty());
            let parsed = bald_coff::CoffObject::parse("manifest", &bytes).unwrap();
            let data = parsed.section_data(&parsed.sections[0]);
            let relocs: Vec<_> = parsed.relocs(0).collect();
            assert_eq!(relocs.len(), 1);
            let offset = u32_at(data, relocs[0].virtual_address as usize).unwrap() as usize;
            let winner = languages.iter().position(|l| *l != 0).unwrap_or(0);
            assert_eq!(data[offset], b'A' + winner as u8);
        }
    }
}
