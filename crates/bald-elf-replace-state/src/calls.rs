//! Sparse source identities of targets GNU PIE localized for actual calls.
use std::path::Path;
type Identity = (u32, u64, u64);
const MAGIC: &[u8; 8] = b"BALDHCL1";
fn encode(generation: [u8; 16], mut targets: Vec<Identity>) -> Vec<u8> {
    targets.sort_unstable();
    targets.dedup();
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&generation);
    for (len, hash, confirm) in targets {
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&hash.to_le_bytes());
        bytes.extend_from_slice(&confirm.to_le_bytes());
    }
    let check = bald_input_cache_check::blob_check(&bytes);
    bytes.extend_from_slice(&check.to_le_bytes());
    bytes
}
fn decode(bytes: &[u8], generation: &[u8; 16]) -> Option<Vec<Identity>> {
    let end = bytes.len().checked_sub(4)?;
    let check = u32::from_le_bytes(bytes.get(end..)?.try_into().ok()?);
    if bytes.get(..8)? != MAGIC
        || bytes.get(8..24)? != generation
        || bald_input_cache_check::blob_check(bytes.get(..end)?) != check
    {
        return None;
    }
    let rows = bytes.get(24..end)?.as_chunks::<20>();
    if !rows.1.is_empty() {
        return None;
    }
    let targets: Vec<_> = rows
        .0
        .iter()
        .map(|row| {
            (
                u32::from_le_bytes(row[..4].try_into().expect("identity length")),
                u64::from_le_bytes(row[4..12].try_into().expect("identity hash")),
                u64::from_le_bytes(row[12..].try_into().expect("identity confirmation")),
            )
        })
        .collect();
    targets.windows(2).all(|pair| pair[0] < pair[1]).then_some(targets)
}
/// An explicit empty proof distinguishes a link with no hidden calls from a missing proof.
pub fn write(cache: &Path, generation: [u8; 16], targets: impl Iterator<Item = Identity>) {
    let path = bald_input_cache_io::side_file(cache, ".elf-hidden-calls");
    let temporary = bald_input_cache_io::side_file(&path, ".tmp");
    if std::fs::write(&temporary, encode(generation, targets.collect())).is_err()
        || std::fs::rename(&temporary, &path).is_err()
    {
        let _ = std::fs::remove_file(path);
    }
}
/// The full link's provenance remains valid through patches that keep its call bindings.
pub fn read(cache: &Path, generation: &[u8; 16]) -> Result<Vec<Identity>, String> {
    let path = bald_input_cache_io::side_file(cache, ".elf-hidden-calls");
    let bytes = std::fs::read(path).map_err(|_| "the GNU hidden-call proof is missing or unreadable")?;
    decode(&bytes, generation).ok_or_else(|| "the GNU hidden-call proof is stale or damaged".into())
}
#[cfg(test)]
mod tests {
    use super::{decode, encode};
    #[test]
    fn sparse_proofs_distinguish_empty_stale_truncated_and_damaged() {
        for targets in [vec![], vec![(1, 2, 3), (4, 5, 6)]] {
            let bytes = encode([7; 16], targets.clone());
            assert_eq!(decode(&bytes, &[7; 16]), Some(targets));
            assert_eq!(decode(&bytes, &[8; 16]), None);
            assert_eq!(decode(&bytes[..bytes.len() - 1], &[7; 16]), None);
            let mut damaged = bytes;
            damaged[23] ^= 1;
            assert_eq!(decode(&damaged, &[7; 16]), None);
        }
    }
}
