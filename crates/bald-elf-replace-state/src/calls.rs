//! Sparse source identities and contributor counts for GNU PIE call binding.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
pub type Identity = (u32, u64, u64);
const MAGIC: &[u8; 8] = b"BALDHCLS";
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    aliases: Vec<(Identity, u32)>,
    groups: Vec<(u32, u32, bool)>,
}
impl Proof {
    fn new(sources: impl Iterator<Item = (Identity, u32, u32, bool)>) -> Option<Self> {
        let (mut aliases, mut groups) = (BTreeMap::new(), BTreeMap::<u32, (BTreeSet<_>, bool)>::new());
        for (source, target, owner, fixed) in sources {
            if aliases.insert(source, target).is_some_and(|old| old != target) {
                return None;
            }
            let group = groups.entry(target).or_default();
            group.0.insert((owner, source));
            group.1 |= fixed;
        }
        Some(Self {
            aliases: aliases.into_iter().collect(),
            groups: groups
                .into_iter()
                .map(|(id, (owners, fixed))| Some((id, u32::try_from(owners.len()).ok()?, fixed)))
                .collect::<Option<_>>()?,
        })
    }
    /// Whether the saved link has any hidden-call source identities.
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }
    pub fn contains(&self, source: &Identity) -> bool {
        self.aliases.binary_search_by_key(source, |&(key, _)| key).is_ok()
    }
    /// Aggregate changed-owner deltas before testing the metadata's zero/nonzero class.
    /// A source the link had no call from is a first call to a target of
    /// its own (each with its identity), which the caller proves the patch
    /// localizes as a full link does: it is returned for that.
    /// Along with them, the sources of each target whose callers come to
    /// none, or from none (`true`): a GNU link writes a called hidden name
    /// local, and the caller writes it as that link would.
    #[expect(clippy::type_complexity, reason = "the groups' changes, and the names whose binding turns")]
    pub fn changes(
        &self,
        changes: &[(Identity, i32)],
    ) -> Result<(Vec<(u32, i32, Option<Identity>)>, Vec<(Identity, bool)>), String> {
        let mut sources = BTreeMap::<Identity, i32>::new();
        for &(key, delta) in changes {
            *sources.entry(key).or_default() += delta;
        }
        let mut groups = BTreeMap::<u32, i32>::new();
        let mut fresh = Vec::new();
        let next = self.groups.last().map_or(Some(0), |&(id, _, _)| id.checked_add(1));
        let mut next = next.ok_or("too many call groups")?;
        for (key, delta) in sources.into_iter().filter(|&(_, delta)| delta != 0) {
            match self.aliases.binary_search_by_key(&key, |&(key, _)| key) {
                Ok(alias) => *groups.entry(self.aliases[alias].1).or_default() += delta,
                Err(_) if delta > 0 => {
                    fresh.push((next, delta, Some(key)));
                    next = next.checked_add(1).ok_or("too many call groups")?;
                }
                Err(_) => return Err("a call the link did not record to a hidden GNU PIE target goes".into()),
            }
        }
        let groups: Vec<_> = groups.into_iter().filter(|&(_, delta)| delta != 0).collect();
        let mut turned = Vec::new();
        for &(id, delta) in &groups {
            let index = self
                .groups
                .binary_search_by_key(&id, |&(id, _, _)| id)
                .map_err(|_| "the GNU hidden-call group is missing")?;
            let (_, count, fixed) = self.groups[index];
            let next = i64::from(count) + i64::from(delta);
            if next < 0 || next > i64::from(u32::MAX) {
                return Err("changed calls to a hidden GNU PIE target need a full link".into());
            }
            if !fixed && (count == 0) != (next == 0) {
                let sources = self.aliases.iter().filter(|&&(_, group)| group == id);
                turned.extend(sources.map(|&(source, _)| (source, next > 0)));
            }
        }
        let deltas = groups.into_iter().map(|(id, delta)| (id, delta, None)).chain(fresh).collect();
        Ok((deltas, turned))
    }
    pub fn apply(&mut self, changes: &[(u32, i32, Option<Identity>)]) {
        for &(id, delta, fresh) in changes {
            if let Some(source) = fresh {
                let count = u32::try_from(delta).expect("proved first call");
                let at = self.aliases.partition_point(|&(key, _)| key < source);
                self.aliases.insert(at, (source, id));
                let at = self.groups.partition_point(|&(group, _, _)| group < id);
                self.groups.insert(at, (id, count, false));
                continue;
            }
            let index = self.groups.binary_search_by_key(&id, |&(id, _, _)| id).expect("proved group");
            self.groups[index].1 =
                u32::try_from(i64::from(self.groups[index].1) + i64::from(delta)).expect("proved count");
        }
    }
    fn encode(&self, generation: [u8; 16]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&generation);
        bytes.extend_from_slice(&(self.aliases.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(self.groups.len() as u32).to_le_bytes());
        for &((len, hash, confirm), group) in &self.aliases {
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(&hash.to_le_bytes());
            bytes.extend_from_slice(&confirm.to_le_bytes());
            bytes.extend_from_slice(&group.to_le_bytes());
        }
        for &(group, count, fixed) in &self.groups {
            bytes.extend_from_slice(&group.to_le_bytes());
            bytes.extend_from_slice(&count.to_le_bytes());
            bytes.extend_from_slice(&u32::from(fixed).to_le_bytes());
        }
        let check = bald_input_cache_check::blob_check(&bytes);
        bytes.extend_from_slice(&check.to_le_bytes());
        bytes
    }
    fn decode(bytes: &[u8], generation: &[u8; 16]) -> Option<Self> {
        let end = bytes.len().checked_sub(4)?;
        let u32_at = |at| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        let u64_at = |at| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
        if bytes.get(..8)? != MAGIC
            || bytes.get(8..24)? != generation
            || bald_input_cache_check::blob_check(bytes.get(..end)?) != u32_at(end)?
        {
            return None;
        }
        let (aliases, groups) = (u32_at(24)? as usize, u32_at(28)? as usize);
        let grouped = 32usize.checked_add(aliases.checked_mul(24)?)?;
        if grouped.checked_add(groups.checked_mul(12)?)? != end {
            return None;
        }
        let aliases: Vec<_> = (0..aliases)
            .map(|i| {
                let at = 32 + i * 24;
                Some(((u32_at(at)?, u64_at(at + 4)?, u64_at(at + 12)?), u32_at(at + 20)?))
            })
            .collect::<Option<_>>()?;
        let groups: Vec<_> = (0..groups)
            .map(|i| {
                let at = grouped + i * 12;
                Some((
                    u32_at(at)?,
                    u32_at(at + 4)?,
                    match u32_at(at + 8)? {
                        0 => false,
                        1 => true,
                        _ => return None,
                    },
                ))
            })
            .collect::<Option<_>>()?;
        if !aliases.windows(2).all(|p| p[0].0 < p[1].0)
            || !groups.windows(2).all(|p| p[0].0 < p[1].0)
            || aliases.iter().any(|&(_, id)| groups.binary_search_by_key(&id, |&(id, _, _)| id).is_err())
        {
            return None;
        }
        Some(Self { aliases, groups })
    }
    pub fn save(&self, cache: &Path, generation: [u8; 16]) {
        let path = bald_input_cache_io::side_file(cache, ".elf-hidden-calls");
        let temporary = bald_input_cache_io::side_file(&path, ".tmp");
        if std::fs::write(&temporary, self.encode(generation)).is_err() || std::fs::rename(&temporary, &path).is_err() {
            let _ = std::fs::remove_file(path);
        }
    }
}
/// An explicit empty proof distinguishes no sensitive calls from missing provenance.
pub fn write(cache: &Path, generation: [u8; 16], sources: impl Iterator<Item = (Identity, u32, u32, bool)>) {
    match Proof::new(sources) {
        Some(proof) => proof.save(cache, generation),
        None => {
            let _ = invalidate(cache);
        }
    }
}
pub fn read(cache: &Path, generation: &[u8; 16]) -> Result<Proof, String> {
    let bytes = std::fs::read(bald_input_cache_io::side_file(cache, ".elf-hidden-calls"))
        .map_err(|_| "the GNU hidden-call proof is missing or unreadable")?;
    Proof::decode(&bytes, generation).ok_or_else(|| "the GNU hidden-call proof is stale or damaged".into())
}
/// Before a changed-count output transaction, absence makes interruption fail closed.
pub fn invalidate(cache: &Path) -> Result<(), String> {
    std::fs::remove_file(bald_input_cache_io::side_file(cache, ".elf-hidden-calls"))
        .map_err(|_| "the GNU hidden-call proof cannot be invalidated".into())
}
#[cfg(test)]
mod tests {
    use super::Proof;
    #[test]
    fn counted_alias_groups_preserve_survivors_and_fixed_local_policy() {
        let (a, b) = ((1, 2, 3), (4, 5, 6));
        let mut proof = Proof::new([(a, 7, 0, false), (a, 7, 0, false), (b, 7, 1, false)].into_iter()).unwrap();
        assert!(!proof.is_empty());
        assert!(Proof::default().is_empty());
        // A first call is told, with a group of its own.
        assert_eq!(Proof::default().changes(&[(a, 1)]).unwrap().0, [(0, 1, Some(a))]);
        assert!(Proof::default().changes(&[(a, -1)]).is_err());
        let (changes, turned) = proof.changes(&[(a, -1)]).unwrap();
        assert!(turned.is_empty());
        proof.apply(&changes);
        // b is the last caller: the target's binding turns, and is told.
        assert_eq!(proof.changes(&[(b, -1)]).unwrap().1, [(a, false), (b, false)]);
        assert!(proof.changes(&[(a, 1), (b, -1)]).unwrap().1.is_empty());
        let fixed = Proof::new([(a, 7, 0, true)].into_iter()).unwrap();
        assert!(fixed.changes(&[(a, -1)]).is_ok());
        // A first call from b, which the fixed proof never saw, gets the
        // next group; applied, its source is one the proof knows.
        let mut fresh = fixed.clone();
        let (first, _) = fresh.changes(&[(b, 1)]).unwrap();
        assert_eq!(first, [(8, 1, Some(b))]);
        fresh.apply(&first);
        assert!(fresh.contains(&b) && fresh.changes(&[(b, -1)]).unwrap().1 == [(b, false)]);
    }
    #[test]
    fn proofs_distinguish_empty_stale_truncated_and_damaged() {
        for proof in [Proof::default(), Proof::new([((1, 2, 3), 4, 5, false)].into_iter()).unwrap()] {
            let bytes = proof.encode([7; 16]);
            assert_eq!(Proof::decode(&bytes, &[7; 16]), Some(proof));
            assert_eq!(Proof::decode(&bytes, &[8; 16]), None);
            assert_eq!(Proof::decode(&bytes[..bytes.len() - 1], &[7; 16]), None);
            let mut damaged = bytes;
            damaged[24] ^= 1;
            assert_eq!(Proof::decode(&damaged, &[7; 16]), None);
        }
    }
}
