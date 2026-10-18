//! Compact ownership, independent of a changed object's local symbol ordering.
pub const WIDTH: usize = 16;
#[derive(Clone, Copy)]
pub struct LocalSlot {
    pub object: u32,
    pub slot: u64,
}
#[derive(Default)]
pub struct LocalSlots(Vec<u8>);
impl LocalSlots {
    pub fn copy_from(bytes: &[u8]) -> Self {
        assert!(bytes.len().is_multiple_of(WIDTH));
        Self(bytes.to_vec())
    }
    pub fn push(&mut self, slot: LocalSlot) {
        if let Some(row) = self.0.last_chunk_mut::<WIDTH>() {
            let owner = u32::from_le_bytes(row[..4].try_into().unwrap());
            let count = u32::from_le_bytes(row[4..8].try_into().unwrap());
            let start = u64::from_le_bytes(row[8..].try_into().unwrap());
            if owner == slot.object
                && start.checked_add(u64::from(count) * 8) == Some(slot.slot)
                && let Some(next) = count.checked_add(1)
            {
                row[4..8].copy_from_slice(&next.to_le_bytes());
                return;
            }
        }
        self.0.extend_from_slice(&slot.object.to_le_bytes());
        self.0.extend_from_slice(&1u32.to_le_bytes());
        self.0.extend_from_slice(&slot.slot.to_le_bytes());
    }
    pub fn encoded(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len() / WIDTH
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn retain_owners(&mut self, mut keep: impl FnMut(u32) -> bool) {
        let mut to = 0;
        for from in (0..self.0.len()).step_by(WIDTH) {
            let object = u32::from_le_bytes(self.0[from..from + 4].try_into().unwrap());
            if keep(object) {
                self.0.copy_within(from..from + WIDTH, to);
                to += WIDTH;
            }
        }
        self.0.truncate(to);
    }
}
