//! Sparse current source policies; immutable root directories remain borrowed.
use crate::{Action, Roots};
use bald_cache_codec::{Cursor, write_usize};
impl Roots<'_> {
    pub fn suppressed(&self, key: u128) -> bool {
        self.suppressed.contains(&key)
    }
    pub fn suppress(&mut self, key: u128, yes: bool) {
        if yes {
            self.suppressed.insert(key);
        } else {
            self.suppressed.remove(&key);
        }
    }
    pub fn boundary(&self, key: u128) -> Option<(u32, u32)> {
        self.boundaries.get(&key).copied().or_else(|| {
            let row = crate::seeds::find(self.initial_boundaries.slice(), 24, key)?;
            Some((
                u32::from_le_bytes(row[16..20].try_into().ok()?),
                u32::from_le_bytes(row[20..24].try_into().ok()?),
            ))
        })
    }
    pub fn set_boundary(&mut self, key: u128, symbol: u32, offset: u32) {
        let unchanged =
            crate::seeds::find(self.initial_boundaries.slice(), 24, key).is_some_and(|row| {
                row[16..20] == symbol.to_le_bytes() && row[20..24] == offset.to_le_bytes()
            });
        if unchanged {
            self.boundaries.remove(&key);
        } else {
            self.boundaries.insert(key, (symbol, offset));
        }
    }
    pub fn private_size(&self, key: u128) -> Option<u32> {
        self.private_sizes.get(&key).copied().or_else(|| {
            let row = crate::seeds::find(self.initial_sizes.slice(), 20, key)?;
            Some(u32::from_le_bytes(row[16..20].try_into().ok()?))
        })
    }
    pub fn set_private_size(&mut self, key: u128, size: u32) {
        let unchanged = crate::seeds::find(self.initial_sizes.slice(), 20, key)
            .is_some_and(|row| row[16..20] == size.to_le_bytes());
        if unchanged {
            self.private_sizes.remove(&key);
        } else {
            self.private_sizes.insert(key, size);
        }
    }
    #[inline(always)]
    pub fn encode_updates(&self, out: &mut Vec<u8>) {
        self.encode_action_updates(out);
        if let Some(order) = &self.selection_order {
            order.write(out);
        }
    }
    fn encode_action_updates(&self, out: &mut Vec<u8>) {
        if self.suppressed.is_empty() && self.boundaries.is_empty() && self.private_sizes.is_empty()
        {
            if self.has_aliases() || self.has_private_sections() || self.has_boundary_sources() {
                out.extend_from_slice(&[0; 24]);
            }
            return;
        }
        self.encode_updates_present(out);
    }
    #[inline(never)]
    fn encode_updates_present(&self, out: &mut Vec<u8>) {
        write_usize(out, self.suppressed.len());
        for key in &self.suppressed {
            out.extend_from_slice(&key.to_le_bytes());
        }
        write_usize(out, self.boundaries.len());
        for (key, (symbol, offset)) in &self.boundaries {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&symbol.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
        }
        write_usize(out, self.private_sizes.len());
        for (key, size) in &self.private_sizes {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
    }
    #[inline(always)]
    pub fn read_updates(&mut self, c: &mut Cursor<'_>) -> Option<()> {
        self.read_action_updates(c)?;
        if let Some(order) = &mut self.selection_order {
            let current = crate::order::Order::read(c)?;
            order.root = current.root;
            order.inline = current.inline;
        }
        Some(())
    }
    fn read_action_updates(&mut self, c: &mut Cursor<'_>) -> Option<()> {
        if !self.has_aliases() && !self.has_private_sections() && !self.has_boundary_sources() {
            return Some(());
        }
        self.read_updates_present(c)
    }
    #[inline(never)]
    fn read_updates_present(&mut self, c: &mut Cursor<'_>) -> Option<()> {
        for _ in 0..c.count(16)? {
            let key = u128::from_le_bytes(c.array()?);
            if self.suppressed.last().is_some_and(|&old| old >= key)
                || !self
                    .for_key(key)
                    .any(|r| matches!(r.action, Action::Alias(_)))
            {
                return None;
            }
            self.suppressed.insert(key);
        }
        let count = c.count(24)?;
        if count > self.sources.slice().len() / 8 {
            return None;
        }
        for _ in 0..count {
            let key = u128::from_le_bytes(c.array()?);
            let value = (
                u32::from_le_bytes(c.array()?),
                u32::from_le_bytes(c.array()?),
            );
            if self
                .boundaries
                .last_key_value()
                .is_some_and(|(&old, _)| old >= key)
                || !self.for_key(key).any(|r| {
                    matches!(
                        r.action,
                        Action::BoundarySource { .. } | Action::SectionBoundary { .. }
                    )
                })
            {
                return None;
            }
            self.boundaries.insert(key, value);
        }
        let count = c.count(20)?;
        if count > self.private.slice().len() / 8 {
            return None;
        }
        for _ in 0..count {
            let key = u128::from_le_bytes(c.array()?);
            let size = u32::from_le_bytes(c.array()?);
            if self
                .private_sizes
                .last_key_value()
                .is_some_and(|(&old, _)| old >= key)
                || !self
                    .for_key(key)
                    .any(|r| matches!(r.action, Action::PrivateSection { .. }))
            {
                return None;
            }
            self.private_sizes.insert(key, size);
        }
        Some(())
    }
}
