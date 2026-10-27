//! One owned locale per matching worker and invocation, never a process locale.
use crate::api::{self, Api};
use std::cell::RefCell;
thread_local! {
    static CURRENT: RefCell<[Option<Locale>; 2]> = const { RefCell::new([None, None]) };
    #[cfg(test)]
    pub(super) static CREATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[derive(Clone, Copy)]
pub(super) enum Policy {
    Symbols,
    Filenames,
}
impl Policy {
    fn index(self) -> usize {
        match self {
            Self::Symbols => 0,
            Self::Filenames => 1,
        }
    }
    fn mask(self) -> i32 {
        match self {
            Self::Symbols => libc::LC_CTYPE_MASK,
            Self::Filenames => libc::LC_CTYPE_MASK | libc::LC_COLLATE_MASK,
        }
    }
}
struct Locale {
    generation: u64,
    api: &'static Api,
    handle: libc::locale_t,
}
impl Locale {
    fn new(generation: u64, policy: Policy) -> anyhow::Result<Self> {
        let api = api::get()?;
        let mask = policy.mask();
        // SAFETY: newlocale creates an immutable owned locale. Environment
        // variables are a snapshot for this invocation, not read on each match.
        let mut handle = unsafe { (api.newlocale)(mask, c"".as_ptr(), std::ptr::null_mut()) };
        if handle.is_null() {
            handle = unsafe { (api.newlocale)(mask, c"C".as_ptr(), std::ptr::null_mut()) };
        }
        anyhow::ensure!(
            !handle.is_null(),
            "cannot initialize pattern matching locale"
        );
        #[cfg(test)]
        CREATIONS.with(|count| count.set(count.get() + 1));
        Ok(Self {
            generation,
            api,
            handle,
        })
    }
}
impl Drop for Locale {
    fn drop(&mut self) {
        // The matching guard has restored the worker's previous locale before
        // this cache can be replaced or the worker can exit.
        unsafe {
            (self.api.freelocale)(self.handle);
        }
    }
}
struct Restore(libc::locale_t, &'static Api);
impl Drop for Restore {
    fn drop(&mut self) {
        unsafe {
            (self.1.uselocale)(self.0);
        }
    }
}
pub(super) fn matches(
    pattern: &[u8],
    name: &[u8],
    flags: i32,
    policy: Policy,
) -> anyhow::Result<bool> {
    let generation = bald_execution::generation().unwrap_or(0);
    CURRENT.with(|slot| {
        let mut slots = slot.borrow_mut();
        let slot = &mut slots[policy.index()];
        if slot
            .as_ref()
            .is_none_or(|locale| locale.generation != generation)
        {
            *slot = Some(Locale::new(generation, policy)?);
        }
        let locale = slot.as_ref().unwrap();
        // uselocale only changes this worker, and Restore runs before the
        // borrowed cache entry may be replaced, including on unwinding.
        let previous = unsafe { (locale.api.uselocale)(locale.handle) };
        anyhow::ensure!(
            !previous.is_null(),
            "cannot install pattern matching locale"
        );
        let _restore = Restore(previous, locale.api);
        Ok(
            unsafe { (locale.api.fnmatch)(pattern.as_ptr().cast(), name.as_ptr().cast(), flags) }
                == 0,
        )
    })
}
