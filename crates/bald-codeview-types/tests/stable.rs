mod reference;

use bald_codeview_types::{FIRST, Index, Map, Space, StableRecord, stable_graph_records};

type Output = Vec<(Index, Vec<u8>, Vec<u8>)>;

fn normalized(result: anyhow::Result<Vec<StableRecord>>) -> Result<Output, String> {
    result
        .map(|records| {
            records
                .into_iter()
                .map(|r| (r.index, r.old, r.new))
                .collect()
        })
        .map_err(|e| e.to_string())
}

fn check(old: &[u8], new: &[u8], map: &Map) {
    assert_eq!(
        normalized(stable_graph_records(old, new, map)),
        normalized(reference::stable_graph_records(old, new, map))
    );
}

fn stream(count: usize, primitive: u32) -> Vec<u8> {
    let mut out = 4u32.to_le_bytes().to_vec();
    for i in 0..count {
        // Empty records between large/small reference lists exercise scratch
        // clearing and decreasing lengths, not just fixed-size vector reuse.
        let refs = [32, 0, 1, 17, 0, 3][i % 6];
        out.extend_from_slice(&((6 + refs * 4) as u16).to_le_bytes());
        out.extend_from_slice(&0x1201u16.to_le_bytes());
        out.extend_from_slice(&(refs as u32).to_le_bytes());
        for r in 0..refs {
            let value = if r % 2 == 0 {
                primitive
            } else {
                FIRST + i as u32
            };
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    out
}

#[test]
fn mixed_reference_lists_and_primitive_edits_match_original() {
    check(&[], &[], &Map::embedded(Vec::new()));
    for count in 0..100 {
        let old = stream(count, 0x74);
        let new = stream(count, 0x75);
        let map = Map::embedded(
            (0..count)
                .map(|i| Index {
                    space: Space::Type,
                    value: FIRST + (count - i - 1) as u32,
                })
                .collect(),
        );
        check(&old, &new, &map);
        check(&old, &old, &map);
        // Truncations, malformed lengths/counts and remap failures keep their
        // original diagnostics, including failures after prior valid records.
        for end in (0..new.len()).step_by(7) {
            check(&old, &new[..end], &map);
            check(&new[..end], &new[..end], &map);
        }
        if count > 0 {
            for at in [4, 6, 8, 12, 16, new.len() - 1] {
                let mut corrupt = new.clone();
                corrupt[at] ^= 0xff;
                check(&old, &corrupt, &map);
            }
            let invalid_map = Map::embedded(vec![
                Index {
                    space: Space::Id,
                    value: FIRST
                };
                count
            ]);
            check(&old, &new, &invalid_map);
            check(&old, &old, &invalid_map);
        }
    }
}
