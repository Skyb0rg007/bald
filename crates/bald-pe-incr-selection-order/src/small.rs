//! Bounded order proofs committed with the main state instead of a side store.
use super::{MAGIC, archive, decode, encode, indices};
use bald_cache_codec::{Cursor, write_usize};
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRead;
use bald_pe_incr_namespace::{self as namespace, semantic};
use bald_pe_incr_roots::order::INLINE_LIMIT;
use bald_pe_incr_source_state::Pending;
use bald_pe_incr_state::state::State;
use bald_relink_reuse::{Key, Session};
use bald_relink_state_map::initial;
const MAGIC_SMALL: &[u8; 8] = b"PEORDI01";
const OWNERS: usize = 16;
fn check(bytes: &[u8]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"PE-inline-order-v1");
    key.bytes(bytes);
    key.finish()
}

const IDENTITY: u8 = 1;
const COMMUTATIVE: u8 = 2;
const NATIVE: u8 = 4;
struct Small {
    flags: u8,
    ceiling: u64,
    order: Vec<u32>,
    rows: Vec<(u32, [u8; 48])>,
}
impl Small {
    fn read(bytes: &[u8], generation: [u8; 16]) -> Option<Self> {
        if bytes.len() > INLINE_LIMIT {
            return None;
        }
        let (payload, seal) = bytes.split_at_checked(bytes.len().checked_sub(16)?)?;
        if check(payload) != seal {
            return None;
        }
        let mut c = Cursor::new(payload);
        if c.array::<8>()? != *MAGIC_SMALL || c.array::<16>()? != generation {
            return None;
        }
        let flags = c.array::<1>()?[0];
        let ceiling = c.word()?;
        let order = c.list(4, |c| Some(u32::from_le_bytes(c.array()?)))?;
        let rows = c.list(52, |c| Some((u32::from_le_bytes(c.array()?), c.array()?)))?;
        if flags & !7 != 0
            || order.len() > OWNERS
            || rows.len() > OWNERS
            || rows.windows(2).any(|p| p[0].0 >= p[1].0)
            || !c.is_done()
        {
            return None;
        }
        Some(Self {
            flags,
            ceiling,
            order,
            rows,
        })
    }
    fn encode(&self, generation: [u8; 16]) -> Option<Vec<u8>> {
        if self.order.len() > OWNERS || self.rows.len() > OWNERS {
            return None;
        }
        let mut out = MAGIC_SMALL.to_vec();
        out.extend_from_slice(&generation);
        out.push(self.flags);
        out.extend_from_slice(&self.ceiling.to_le_bytes());
        out.extend_from_slice(&encode(&self.order));
        write_usize(&mut out, self.rows.len());
        for (owner, row) in &self.rows {
            out.extend_from_slice(&owner.to_le_bytes());
            out.extend_from_slice(row);
        }
        out.extend_from_slice(&check(&out));
        (out.len() <= INLINE_LIMIT).then_some(out)
    }
    fn map(&self, session: &Session, generation: [u8; 16]) -> Option<[u8; 16]> {
        let owners = initial(
            session,
            self.rows
                .iter()
                .map(|(k, v)| (u128::from(*k), v.to_vec()))
                .collect(),
        )?;
        initial(
            session,
            vec![
                (0, MAGIC.to_vec()),
                (1, generation.to_vec()),
                (2, owners.to_vec()),
                (3, bald_relink_state_map::empty().to_vec()),
                (4, encode(&self.order)),
                (5, vec![u8::from(self.flags & IDENTITY != 0)]),
                (6, vec![u8::from(self.flags & COMMUTATIVE != 0)]),
                (7, self.ceiling.to_le_bytes().to_vec()),
                (8, vec![u8::from(self.flags & NATIVE != 0)]),
                (9, vec![1]),
                (10, vec![1]),
            ],
        )
    }
    fn promote(
        &self,
        state: &mut State<'_>,
        cache: CacheRead<'_>,
        pending: &mut Option<Pending>,
    ) -> Result<(), String> {
        let session = Pending::ensure(cache, pending)
            .ok_or("selected order publication session is unavailable")?;
        let root = self
            .map(&session, state.generation)
            .ok_or("selected order promotion failed")?;
        let order = state
            .roots
            .as_mut()
            .unwrap()
            .selection_order
            .as_mut()
            .unwrap();
        order.root = root;
        order.inline.clear();
        Ok(())
    }
}
pub(super) fn record(
    generation: [u8; 16],
    ceiling: usize,
    rows: &[(u128, Vec<u8>)],
    order: &[u32],
    commutative: bool,
    native: bool,
) -> Option<Vec<u8>> {
    if rows.len() > OWNERS || order.len() > OWNERS {
        return None;
    }
    Small {
        flags: IDENTITY
            | if commutative { COMMUTATIVE } else { 0 }
            | if native { NATIVE } else { 0 },
        ceiling: ceiling as u64,
        order: order.to_vec(),
        rows: rows
            .iter()
            .map(|(k, v)| Some((u32::try_from(*k).ok()?, v.as_slice().try_into().ok()?)))
            .collect::<Option<_>>()?,
    }
    .encode(generation)
}
pub(super) fn prior(state: &State<'_>) -> Option<(Vec<u32>, bool)> {
    let order = state.roots.as_ref()?.selection_order.as_ref()?;
    let small = Small::read(&order.inline, state.generation)?;
    Some((
        decode(&encode(&small.order), state)?,
        small.flags & COMMUTATIVE != 0,
    ))
}
/// False means the bounded proof was promoted before any dirty rows were read;
/// the existing paged path must perform the same dependency checks afterward.
pub(super) fn prepare(
    state: &mut State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    cache: CacheRead<'_>,
    selection_proven: bool,
    needs_guid_order: bool,
    pending: &mut Option<Pending>,
) -> Result<bool, String> {
    let mut small = Small::read(
        &state
            .roots
            .as_ref()
            .unwrap()
            .selection_order
            .as_ref()
            .unwrap()
            .inline,
        state.generation,
    )
    .ok_or("inline selected order proof is unavailable")?;
    let additions = objects
        .iter()
        .filter(|(oi, _)| semantic(&state.objects[*oi].name))
        .filter(|(oi, _)| {
            small
                .rows
                .binary_search_by_key(&(*oi as u32), |r| r.0)
                .is_err()
        })
        .count();
    if small.rows.len().saturating_add(additions) > OWNERS {
        small.promote(state, cache, pending)?;
        return Ok(false);
    }
    let retired = objects
        .iter()
        .any(|(oi, _)| state.objects[*oi].name == "<removed>");
    if retired && needs_guid_order {
        return Err(
            "archive selection dependencies changed: GUID owner retirement needs current selection"
                .into(),
        );
    }
    let independent = objects
        .iter()
        .filter(|(oi, _)| semantic(&state.objects[*oi].name))
        .all(|(_, o)| namespace::native_order_independent(o));
    let native_selection = !needs_guid_order && independent && small.flags & NATIVE != 0;
    let mut valid = small.flags & COMMUTATIVE != 0 && !retired;
    let mut born = false;
    for (oi, object) in objects
        .iter()
        .filter(|(oi, _)| semantic(&state.objects[*oi].name))
    {
        let digest = bald_pe_write_plan::coff_content_digest(object);
        let at = small.rows.binary_search_by_key(&(*oi as u32), |r| r.0);
        let previous = at.ok().map(|i| small.rows[i].1);
        if let Some(previous) = &previous {
            if previous[..16] != state.objects[*oi].digest {
                return Err("selected namespace owner is stale".into());
            }
        } else {
            let new_cgu = state.objects[*oi].digest == [0; 16] && object.name.ends_with(".rcgu.o");
            let new_member =
                archive(&object.name, state).is_some() && state.objects[*oi].digest == digest;
            if (*oi as u64) < small.ceiling
                || !(new_cgu || new_member)
                || needs_guid_order
                || state
                    .roots
                    .as_ref()
                    .unwrap()
                    .selection_order
                    .as_ref()
                    .unwrap()
                    .owners
                    .is_some()
            {
                return Err("selected namespace owner is absent".into());
            }
            born = true;
            valid = false;
        }
        let dependencies = namespace::dependencies(object);
        if previous.as_ref().is_some_and(|p| p[32..] != dependencies)
            && !selection_proven
            && !native_selection
        {
            return Err("archive selection dependencies changed".into());
        }
        let mut guard = [0; 16];
        if let Some(scope) = namespace::parse(object) {
            let current = namespace::shared::guard(object, &scope, &state.names, *oi as u32);
            guard = current.unwrap_or([0; 16]);
            if current.is_none()
                || previous.as_ref().is_some_and(|p| p[16..32] != guard)
                || scope.common.iter().any(|key| state.names.strong(*key))
            {
                valid = false;
            }
        } else {
            valid = false;
        }
        let mut row = [0; 48];
        row[..16].copy_from_slice(&digest);
        row[16..32].copy_from_slice(&guard);
        row[32..].copy_from_slice(&dependencies);
        match at {
            Ok(at) => small.rows[at].1 = row,
            Err(at) => small.rows.insert(at, (*oi as u32, row)),
        }
    }
    if !valid {
        if small.flags & IDENTITY == 0 {
            return Err("changed namespace needs a current order proof".into());
        }
        let physical = indices(state).ok_or("physical owner index overflows")?;
        if state
            .roots
            .as_ref()
            .unwrap()
            .selection_order
            .as_ref()
            .unwrap()
            .owners
            .as_deref()
            .is_some_and(|o| o != physical)
        {
            return Err("changed namespace cannot consume reordered selection".into());
        }
        small.flags &= !COMMUTATIVE;
    }
    if born || retired {
        small.order = indices(state).ok_or("physical owner index overflows")?;
        small.ceiling = state.objects.len() as u64;
    }
    if !independent {
        small.flags &= !NATIVE;
    }
    if let Some(order) = state
        .roots
        .as_ref()
        .unwrap()
        .selection_order
        .as_ref()
        .unwrap()
        .owners
        .as_deref()
    {
        small.order = order.to_vec();
        let physical = indices(state).ok_or("physical owner index overflows")?;
        small.flags = (small.flags & !IDENTITY) | u8::from(order == physical.as_slice());
    }
    if let Some(bytes) = small.encode(state.generation) {
        state
            .roots
            .as_mut()
            .unwrap()
            .selection_order
            .as_mut()
            .unwrap()
            .inline = bytes;
    } else {
        small.promote(state, cache, pending)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{COMMUTATIVE, IDENTITY, NATIVE, Small, record};
    use bald_env::CacheMode;
    use bald_input_cache_state::{CacheHandles, open_for_output};
    use bald_input_storage::LinkStorage;
    use bald_relink_reuse::Session;
    use bald_relink_state_map::Tree;
    use std::path::Path;
    use std::sync::Arc;
    fn session(dir: &Path) -> Arc<Session> {
        let storage = LinkStorage::new();
        let state = open_for_output(
            &storage,
            &CacheMode::Path(dir.join("cache")),
            &dir.join("out"),
            1,
            1,
            0,
            true,
        )
        .unwrap();
        Session::open_proven(CacheHandles::new(Some(&state)).commit().read(), "pe").unwrap()
    }
    #[test]
    fn inline_proofs_reject_wrong_generations_flags_duplicate_owners_and_truncation() {
        let generation = [7; 16];
        let rows = vec![(1, vec![8; 48]), (3, vec![9; 48])];
        let bytes = record(generation, 4, &rows, &[3, 1], true, true).unwrap();
        let proof = Small::read(&bytes, generation).unwrap();
        assert_eq!(proof.flags, IDENTITY | COMMUTATIVE | NATIVE);
        assert_eq!(proof.order, [3, 1]);
        assert_eq!(proof.rows[1], (3, [9; 48]));
        assert!(Small::read(&bytes, [6; 16]).is_none());
        for n in 0..bytes.len() {
            assert!(Small::read(&bytes[..n], generation).is_none());
        }
        for at in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(Small::read(&bad, generation).is_none());
        }
        let mut bad = bytes.clone();
        bad[24] = 8;
        assert!(Small::read(&bad, generation).is_none());
        let mut duplicate = proof;
        duplicate.rows[1].0 = 1;
        assert!(Small::read(&duplicate.encode(generation).unwrap(), generation).is_none());
        let rows = (0..17).map(|i| (i, vec![2; 48])).collect::<Vec<_>>();
        assert!(record(generation, 17, &rows, &[], true, true).is_none());
    }
    #[test]
    fn promotion_preserves_every_owner_and_all_order_dependency_flags() {
        let dir = tempfile::tempdir().unwrap();
        let s = session(dir.path());
        let proof = Small {
            flags: IDENTITY | NATIVE,
            ceiling: 42,
            order: vec![3, 1],
            rows: (0..17).map(|i| (i, [i as u8; 48])).collect(),
        };
        assert!(proof.encode([7; 16]).is_none());
        let root = proof.map(&s, [7; 16]).unwrap();
        s.save();
        let s = session(dir.path());
        let tree = Tree::new(&s, root).unwrap();
        for (key, expected) in [
            (1, vec![7; 16]),
            (5, vec![1]),
            (6, vec![0]),
            (8, vec![1]),
            (9, vec![1]),
            (10, vec![1]),
        ] {
            assert_eq!(tree.get(key).unwrap().unwrap().as_ref(), expected);
        }
        assert_eq!(tree.get(7).unwrap().unwrap().as_ref(), 42u64.to_le_bytes());
        assert_eq!(
            tree.get(4).unwrap().unwrap().as_ref(),
            super::encode(&[3, 1])
        );
        let owners = tree.get(2).unwrap().unwrap();
        let owners = Tree::new(&s, owners.as_ref().try_into().unwrap()).unwrap();
        for i in 0u128..17 {
            assert_eq!(owners.get(i).unwrap().unwrap().as_ref(), [i as u8; 48]);
        }
    }
}
