//! Selector metadata occupies otherwise unused synthetic-import record fields.
#[derive(Clone, Copy)]
pub struct ObjcSlot {
    pub stub: u64,
    pub selref: u64,
    pub string: u64,
    pub span: u64,
    pub users: u64,
}
#[derive(Default)]
pub struct Slots {
    pub slots: Vec<ObjcSlot>,
    pub base: u64,
    pub stride: u64,
}
impl Slots {
    pub fn get(&self, stub: u64) -> Option<ObjcSlot> {
        if stub == 0 {
            return None;
        }
        let slot = *self
            .slots
            .get(usize::try_from((stub - self.base) / self.stride).ok()?)?;
        assert_eq!(slot.stub, stub);
        Some(slot)
    }
    pub fn count(&mut self, refs: impl Iterator<Item = u64>) {
        for stub in refs {
            let slot = &mut self.slots[((stub - self.base) / self.stride) as usize];
            assert_eq!(slot.stub, stub);
            slot.users += 1 + (1u64 << 32);
        }
    }
}
