//! Enumerate only a requested binding's current users, retiring old edges
//! after a module has been replayed. No input read is needed for unrelated names.
pub mod source;
use bald_pe_incr_dependencies::Users;
use bald_pe_incr_state::state::{PATCHED, State};

struct View<'a> {
    inline: &'a [(u32, u32)],
    objects: &'a [u32],
    overflow: &'a [u8],
    current: &'a [(u128, u32)],
    count: usize,
}
impl View<'_> {
    fn lookup(&self, key: u128, snapshot: Option<u32>) -> Option<Users> {
        let first = self.current.partition_point(|row| row.0 < key);
        let end = first + self.current[first..].partition_point(|row| row.0 == key);
        let mut objects: Vec<_> = self.current[first..end].iter().map(|row| row.1).collect();
        let mut rooted = false;
        if let Some(name) = snapshot {
            let saved = match self.inline.binary_search_by_key(&name, |row| row.0) {
                Ok(at) => {
                    let start = self.inline[at].1 as usize;
                    let end = self
                        .inline
                        .get(at + 1)
                        .map_or(self.objects.len(), |row| row.1 as usize);
                    Users {
                        rooted: false,
                        objects: self.objects.get(start..end)?.to_vec(),
                    }
                }
                Err(_) => bald_pe_incr_dependencies::users(self.overflow, name, self.count)?,
            };
            rooted = saved.rooted;
            objects.extend(
                saved
                    .objects
                    .into_iter()
                    .filter(|&object| self.current.binary_search(&(PATCHED, object)).is_err()),
            );
        }
        if objects.iter().any(|&object| object as usize >= self.count) {
            return None;
        }
        objects.sort_unstable();
        objects.dedup();
        Some(Users { rooted, objects })
    }
}

/// A missing old owner group cannot prove that a binding has no callers.
/// Rooted users remain explicit; callers must implement their root semantics.
pub fn users(state: &State, key: u128) -> Option<Users> {
    if let Some(objects) = state
        .roots
        .as_ref()
        .and_then(|roots| roots.numeric_users.as_ref())
        .and_then(|map| map.get(&key))
    {
        return Some(Users {
            rooted: true,
            objects: objects.clone(),
        });
    }
    if key == PATCHED {
        return None;
    }
    let at = state.names.search(key).ok();
    if at.is_none()
        && state
            .added
            .binary_search_by_key(&key, |row| row.key)
            .is_err()
    {
        return None;
    }
    let snapshot = match at.filter(|&at| {
        state
            .used
            .get(at / 64)
            .is_none_or(|word| word >> (at % 64) & 1 != 0)
    }) {
        Some(at) => Some(u32::try_from(at).ok()?),
        None => None,
    };
    View {
        inline: &state.referencers,
        objects: &state.referencer_objects,
        overflow: &state.overflow_users,
        current: &state.referenced,
        count: state.objects.len(),
    }
    .lookup(key, snapshot)
}

#[cfg(test)]
mod tests;
