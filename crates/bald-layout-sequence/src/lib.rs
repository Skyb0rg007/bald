//! Dependency-keyed address runs. A changed run invalidates successors only
//! while its end address differs; earlier runs remain reusable.
use anyhow::{Context, Result, ensure};
use bald_relink_reuse::{Key, Session};
pub fn place(
    session: Option<&Session>,
    domain: &[u8],
    start: u64,
    shape: &[(u64, u64)],
) -> Result<(u64, Vec<u64>)> {
    // Only retained plans need a dependency key.
    let reuse = session.map(|session| {
        let mut key = Key::with_capacity(64 + shape.len() * 16);
        key.bytes(b"layout-sequence-v1");
        key.bytes(domain);
        key.word(start);
        key.word(shape.len() as u64);
        for &(align, size) in shape {
            key.word(align);
            key.word(size);
        }
        (session, key.finish())
    });
    if let Some((session, key)) = reuse
        && let Some(bytes) = session.probe_plan("address-runs", key)
        && bytes.len() == shape.len().saturating_add(1).saturating_mul(8)
    {
        let mut words = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_le_bytes(*b));
        let end = words.next().unwrap();
        let addresses = words.collect();
        session.accept_plan("address-runs", key, bytes);
        return Ok((end, addresses));
    }
    let mut end = start;
    let mut addresses = Vec::with_capacity(shape.len());
    for &(align, size) in shape {
        ensure!(align != 0, "layout alignment must be nonzero");
        end = bald_arithmetic::checked_align_up(end, align)
            .context("address layout alignment overflow")?;
        addresses.push(end);
        end = end
            .checked_add(size)
            .context("address layout size overflow")?;
    }
    if let Some((session, key)) = reuse {
        let bytes: Vec<_> = std::iter::once(end)
            .chain(addresses.iter().copied())
            .flat_map(u64::to_le_bytes)
            .collect();
        session.record(key, &bytes);
    }
    Ok((end, addresses))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_runs_preserve_alignment_and_refuse_overflow() {
        assert_eq!(
            place(None, b"test", 3, &[(4, 5), (16, 2), (1, 0)]).unwrap(),
            (18, vec![4, 16, 18])
        );
        assert!(place(None, b"test", u64::MAX, &[(4, 0)]).is_err());
        assert!(place(None, b"test", u64::MAX, &[(1, 1)]).is_err());
        assert!(place(None, b"test", 0, &[(0, 1)]).is_err());
    }
}
