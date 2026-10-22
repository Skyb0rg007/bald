//! Build exact cold target facts without per-head map nodes or owner vectors.
use anyhow::{Result, anyhow};
use bald_elf_incr_cet_state::{
    COVERAGE, COVERAGE_KEY, OVERRIDES_KEY, Record, Target, empty_overrides, key,
};
use bald_elf_incr_endbr::Source;
use bald_relink_reuse::Session;

enum Owners {
    None,
    One(u32),
    Many(Vec<u32>),
}
impl Owners {
    fn push(&mut self, owner: u32) {
        match self {
            Self::None => *self = Self::One(owner),
            Self::One(previous) if *previous == owner => {}
            Self::One(previous) => *self = Self::Many(vec![*previous, owner]),
            Self::Many(owners) => owners.push(owner),
        }
    }
    fn encode(self, target: Target) -> Option<Vec<u8>> {
        match self {
            Self::None => Record::encode_parts(target, target, &[]),
            Self::One(owner) => Record::encode_parts(target, target, &[owner]),
            Self::Many(mut owners) => {
                owners.sort_unstable();
                owners.dedup();
                Record::encode_parts(target, target, &owners)
            }
        }
    }
}
struct Row {
    offset: u64,
    target: Target,
    owners: Owners,
}

/// Source symbol order commonly follows placement order. A cursor only predicts
/// the next row: equality is still required, and arbitrary order uses the exact
/// sorted-directory lookup. Repeated aliases can reuse the preceding row.
fn row_index(rows: &[Row], offset: u64, next: &mut usize) -> Option<usize> {
    if rows.get(*next).is_some_and(|row| row.offset == offset) {
        let index = *next;
        *next += 1;
        return Some(index);
    }
    if *next != 0 && rows[*next - 1].offset == offset {
        return Some(*next - 1);
    }
    let index = rows.binary_search_by_key(&offset, |row| row.offset).ok()?;
    *next = index + 1;
    Some(index)
}

#[inline(never)]
pub(super) fn stage(
    out: &[u8],
    pad: &[u8],
    hard: &[usize],
    sources: &mut [Source<'_>],
    session: &Session,
) -> Result<()> {
    let count = sources
        .iter()
        .try_fold(0usize, |count, source| {
            count.checked_add(source.heads.len())
        })
        .ok_or_else(|| anyhow!("landing-pad target directory is too large"))?;
    let mut rows = Vec::with_capacity(count);
    for source in sources.iter() {
        for head in &source.heads {
            let at = head.offset as usize;
            rows.push(Row {
                offset: head.offset,
                target: Target {
                    count: 0,
                    hard: hard.binary_search(&at).is_ok(),
                    raw: head.complete && (out.get(at..at + 4) == Some(pad) || head.rewritten),
                },
                owners: Owners::None,
            });
        }
    }
    rows.sort_unstable_by_key(|row| row.offset);
    rows.dedup_by(|later, earlier| {
        if later.offset != earlier.offset {
            return false;
        }
        earlier.target.raw |= later.target.raw;
        earlier.target.hard |= later.target.hard;
        true
    });
    for source in sources.iter_mut() {
        for reference in &mut source.references {
            reference
                .targets
                .retain(|at| rows.binary_search_by_key(at, |row| row.offset).is_ok());
        }
        source.references.retain(|r| !r.targets.is_empty());
        for reference in source.references.iter().filter(|r| !r.direct) {
            for at in reference.targets.iter() {
                let index = rows.binary_search_by_key(at, |row| row.offset).unwrap();
                let row = &mut rows[index];
                row.target.count = row
                    .target
                    .count
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("landing-pad reference count overflow"))?;
            }
        }
    }
    for source in sources {
        let owner = (source.heads.len() > 8)
            .then(|| source.record.and_then(|r| u32::try_from(r.index()).ok()))
            .flatten();
        let mut next = 0;
        for head in &mut source.heads {
            let index = row_index(&rows, head.offset, &mut next).unwrap();
            let row = &mut rows[index];
            head.baseline = row.target;
            if let Some(owner) = owner {
                row.owners.push(owner);
            }
        }
    }
    let capacity = rows
        .len()
        .checked_add(2)
        .ok_or_else(|| anyhow!("landing-pad target directory is too large"))?;
    let mut items = Vec::with_capacity(capacity);
    for row in rows {
        items.push((
            key(row.offset),
            row.owners
                .encode(row.target)
                .ok_or_else(|| anyhow!("invalid landing-pad owner facts"))?,
        ));
    }
    items.push((OVERRIDES_KEY, empty_overrides()));
    items.push((COVERAGE_KEY, COVERAGE.to_vec()));
    session.stage_state_items(items);
    Ok(())
}

#[cfg(test)]
mod tests;
