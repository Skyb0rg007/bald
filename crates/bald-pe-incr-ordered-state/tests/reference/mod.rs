use bald_cache_codec::{write_blob, write_usize};
use bald_pe_incr_ordered_state::{Groups, Owner, Row, encode_row, group};
const MAGIC: &[u8; 8] = b"BPEORDR6";
fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}
pub fn record(groups: [&[Row]; 2], owners: &[Owner]) -> Vec<u8> {
    if groups.iter().all(|rows| rows.is_empty()) && owners.is_empty() {
        return Vec::new();
    }
    assert!(owners.windows(2).all(|w| w[0].id < w[1].id));
    let mut encoded: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::new());
    let mut offsets: [std::collections::BTreeMap<u32, (u64, u64)>; 2] = std::array::from_fn(|_| Default::default());
    for id in 0..2 {
        let mut by_owner = std::collections::BTreeMap::<u32, Vec<&Row>>::new();
        for row in groups[id] {
            assert_eq!(group(&row.name), Some(id));
            by_owner.entry(row.owner).or_default().push(row);
        }
        for (owner, rows) in by_owner {
            let start = encoded[id].len() as u64;
            let mut data = Vec::new();
            write_usize(&mut data, rows.len());
            for row in rows {
                encode_row(row, &mut data);
            }
            encoded[id].extend_from_slice(&hash(&data));
            write_blob(&mut encoded[id], &data);
            offsets[id].insert(owner, (start, encoded[id].len() as u64 - start));
        }
    }
    let mut directory = Vec::with_capacity(owners.len() * 72);
    for owner in owners {
        assert!(owner.id != u32::MAX && owner.groups != 0 && owner.groups <= 3);
        directory.extend_from_slice(&owner.id.to_le_bytes());
        directory.extend_from_slice(&[owner.groups, 0, 0, 0]);
        for shape in owner.shapes {
            directory.extend_from_slice(&shape);
        }
        for entries in &offsets {
            let (at, len) = entries.get(&owner.id).copied().unwrap_or_default();
            directory.extend_from_slice(&at.to_le_bytes());
            directory.extend_from_slice(&len.to_le_bytes());
        }
    }
    let mut bytes = MAGIC.to_vec();
    write_blob(&mut bytes, &directory);
    for data in encoded {
        bytes.extend_from_slice(&hash(&data));
        write_blob(&mut bytes, &data);
    }
    bytes
}
pub fn updates(groups: &Groups<'_>, bytes: &mut Vec<u8>) {
    for extent in groups.extents {
        write_usize(bytes, usize::from(extent.is_some()));
        if let Some((output, start, capacity)) = extent {
            bytes.extend_from_slice(&output.to_le_bytes());
            bytes.extend_from_slice(&start.to_le_bytes());
            bytes.extend_from_slice(&capacity.to_le_bytes());
        }
    }
    write_usize(bytes, groups.named_extents.len());
    for (name, &(output, start, capacity)) in &groups.named_extents {
        write_blob(bytes, name);
        bytes.extend_from_slice(&output.to_le_bytes());
        bytes.extend_from_slice(&start.to_le_bytes());
        bytes.extend_from_slice(&capacity.to_le_bytes());
    }
    write_usize(bytes, groups.updates.len());
    for owner in groups.updates.values() {
        bytes.extend_from_slice(&owner.id.to_le_bytes());
        bytes.extend_from_slice(&[owner.groups, 0, 0, 0]);
        for shape in owner.shapes {
            bytes.extend_from_slice(&shape);
        }
        for id in 0..2 {
            let rows = groups.changed_rows.get(&owner.id).map_or(&[][..], |r| &r[id]);
            let mut data = Vec::new();
            write_usize(&mut data, rows.len());
            for row in rows {
                encode_row(row, &mut data);
            }
            write_blob(bytes, &data);
        }
    }
}
