//! Explicit ownership for resources reclaimed by process exit.

use std::mem::ManuallyDrop;

/// Owns a value whose destructor must not run before process exit.
///
/// Bald's CLI is a one-shot process, and tearing down worker pools or walking
/// a completed link graph can be measurable after the caller-visible work is
/// finished. Wrapping those values here keeps that policy explicit and
/// searchable without scattering raw ownership escapes or restoring any
/// destructor work.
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
}

impl<T> std::ops::Deref for ProcessLifetime<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

#[cfg(test)]
mod tests {
    use super::ProcessLifetime;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SetsOnDrop<'a>(&'a AtomicBool);

    impl Drop for SetsOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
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
        assert_eq!(value.len(), 8);
    }
}
