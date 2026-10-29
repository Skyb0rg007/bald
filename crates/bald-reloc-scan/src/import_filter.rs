//! Direct-mapped duplicate import suppression.
use std::mem::MaybeUninit;
/// A direct-mapped table of recent `(global, kind)` imports. The 1 KiB table
/// stays uninitialized unless enabled: most scans never use it.
pub struct ImportFilter {
    pub on: bool,
    keys: MaybeUninit<[u64; 128]>,
}

impl ImportFilter {
    #[inline(always)]
    pub fn off() -> Self {
        ImportFilter {
            on: false,
            keys: MaybeUninit::uninit(),
        }
    }

    #[inline(always)]
    pub fn enable(&mut self) {
        self.keys.write([u64::MAX; 128]);
        self.on = true;
    }

    #[inline(always)]
    pub fn seen_or_insert(&mut self, slot: usize, key: u64) -> bool {
        debug_assert!(self.on);
        // SAFETY: `on` is set only by `enable`, after it writes every key.
        let keys = unsafe { self.keys.assume_init_mut() };
        if keys[slot] == key {
            true
        } else {
            keys[slot] = key;
            false
        }
    }
}
