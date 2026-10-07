//! Explicit ownership for resources reclaimed by process exit.

use std::mem::ManuallyDrop;

/// Owns a value whose destructor must not run before process exit.
///
/// Bald's CLI is a one-shot process, and tearing down worker pools or walking
/// a completed link graph can be measurable after the caller-visible work is
/// finished. Wrapping those values here keeps that policy explicit and
/// searchable.
#[repr(transparent)]
pub struct ProcessLifetime<T> {
    value: ManuallyDrop<T>,
}

impl<T> ProcessLifetime<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            value: ManuallyDrop::new(value),
        }
    }

    #[inline]
    pub fn value(&self) -> &T {
        &self.value
    }
}

/// Owns a link's resource whose teardown only a one-shot process may leave
/// to exit: there it is a [`ProcessLifetime`], and in any other link (an
/// embedder, or several links in one process) it is dropped at the end of
/// its scope, so nothing a link built outlives it.
pub struct LinkLifetime<T> {
    value: ManuallyDrop<T>,
    scoped: bool,
}

impl<T> LinkLifetime<T> {
    /// `one_shot`: the link's storage is the process's single link
    /// (`StorageOwner::is_one_shot`).
    #[inline]
    pub const fn new(value: T, one_shot: bool) -> Self {
        Self {
            value: ManuallyDrop::new(value),
            scoped: !one_shot,
        }
    }

    #[inline]
    pub fn value(&self) -> &T {
        &self.value
    }
}

impl<T> Drop for LinkLifetime<T> {
    fn drop(&mut self) {
        if self.scoped {
            // SAFETY: the value is dropped once, here, and never read again.
            unsafe { ManuallyDrop::drop(&mut self.value) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LinkLifetime, ProcessLifetime};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SetsOnDrop<'a>(&'a AtomicBool);

    impl Drop for SetsOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn only_a_one_shot_link_leaves_its_resources_to_exit() {
        let (kept, dropped) = (AtomicBool::new(false), AtomicBool::new(false));
        {
            let _one_shot = LinkLifetime::new(SetsOnDrop(&kept), true);
            let _scoped = LinkLifetime::new(SetsOnDrop(&dropped), false);
        }
        assert!(!kept.load(Ordering::Relaxed));
        assert!(dropped.load(Ordering::Relaxed));
    }

    #[test]
    fn dropping_the_owner_does_not_run_the_inner_destructor() {
        let dropped = AtomicBool::new(false);
        {
            let _owner = ProcessLifetime::new(SetsOnDrop(&dropped));
        }
        assert!(!dropped.load(Ordering::Relaxed));
    }

    #[test]
    fn wrapper_preserves_size_and_alignment() {
        assert_eq!(
            std::mem::size_of::<ProcessLifetime<[usize; 3]>>(),
            std::mem::size_of::<[usize; 3]>()
        );
        assert_eq!(
            std::mem::align_of::<ProcessLifetime<[usize; 3]>>(),
            std::mem::align_of::<[usize; 3]>()
        );
    }

    #[test]
    fn owner_keeps_shared_access_to_the_value() {
        let value = ProcessLifetime::new(String::from("retained"));
        assert_eq!(value.value().len(), 8);
    }
}
