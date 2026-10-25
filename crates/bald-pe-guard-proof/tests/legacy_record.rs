use bald_cache_codec::Cursor;
use bald_pe_guard_proof::Proof;
use std::collections::BTreeMap;
#[test]
fn full_proof_bytes_match_legacy_general_single_owner_and_root_paths() {
    let mut legacy = Cursor::new(include_bytes!("legacy-records.bin"));
    for (count, sparse) in [(16, false), (1, false), (1, true), (0, false)] {
        let mut owners: [Vec<(u32, u32)>; 5] = std::array::from_fn(|_| Vec::new());
        let mut counts: [Vec<(u32, u32)>; 5] = std::array::from_fn(|_| Vec::new());
        let pool = (count * 16).max(1);
        for kind in 0..5 {
            for owner in 0..count {
                for j in 0..16 {
                    let rva = if sparse {
                        ((owner * 16 + (j * 7) % 16) as u64 * u64::from(u32::MAX) / pool as u64)
                            as u32
                    } else {
                        0x1000 + ((owner * 7 + j * 17) % pool.min(512)) as u32 * 16
                    } ^ ((kind as u32) << 20);
                    owners[kind].push((owner as u32, rva));
                }
            }
            if !sparse {
                for j in 0..16 {
                    let rva = if j % 2 == 0 {
                        0x1000 + (j % pool.min(512)) as u32 * 16
                    } else {
                        u32::MAX - j as u32
                    };
                    owners[kind].push((u32::MAX, rva ^ ((kind as u32) << 20)));
                }
            }
            let mut map = BTreeMap::new();
            for &(_, rva) in &owners[kind] {
                *map.entry(rva).or_insert(0u32) += 1;
            }
            counts[kind] = map.into_iter().collect();
        }
        let proof = Proof::record(
            std::array::from_fn(|i| owners[i].as_slice()),
            std::array::from_fn(|i| counts[i].as_slice()),
        );
        assert_eq!(proof.bytes(), legacy.blob().unwrap());
    }
    assert!(legacy.is_done());
}
