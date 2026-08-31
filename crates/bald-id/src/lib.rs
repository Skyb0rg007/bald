//! Shared zero-cost primitives for collection-backed entity IDs.
//!
//! The macro lives in a directly depended-on crate so each subsystem owns
//! its concrete ID types. Nothing is re-exported through a facade crate.

/// Define a transparent `u32` entity ID with Bald's uniform construction and
/// indexing API.
///
/// `from_usize_unchecked` is safe because integer truncation cannot violate
/// Rust memory safety. Its caller must have checked the owning collection's
/// capacity at the phase boundary; debug builds retain that assertion while
/// release builds keep the conversion to one cast.
#[macro_export]
macro_rules! define_u32_id {
    ($(#[$attribute:meta])* $visibility:vis struct $name:ident;) => {
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        $(#[$attribute])*
        $visibility struct $name(u32);

        impl $name {
            #[inline]
            $visibility const fn from_u32(value: u32) -> Self {
                Self(value)
            }

            #[inline]
            $visibility fn try_from_usize(value: usize) -> Option<Self> {
                Some(Self(u32::try_from(value).ok()?))
            }

            #[inline(always)]
            $visibility const fn from_usize_unchecked(value: usize) -> Self {
                debug_assert!(value <= u32::MAX as usize);
                Self(value as u32)
            }

            #[inline]
            $visibility const fn get(self) -> u32 {
                self.0
            }

            #[inline]
            $visibility const fn index(self) -> usize {
                self.0 as usize
            }
        }

        const _: [(); std::mem::size_of::<u32>()] =
            [(); std::mem::size_of::<$name>()];
    };
}

#[cfg(test)]
mod tests {
    crate::define_u32_id! {
        pub struct TestId;
    }

    #[test]
    fn generated_ids_have_a_uniform_zero_cost_api() {
        let id = TestId::try_from_usize(7).unwrap();
        assert_eq!(id.get(), 7);
        assert_eq!(id.index(), 7);
        assert_eq!(TestId::from_u32(9).index(), 9);
        assert_eq!(TestId::from_usize_unchecked(11).get(), 11);
        assert_eq!(std::mem::size_of::<TestId>(), std::mem::size_of::<u32>());
    }
}
