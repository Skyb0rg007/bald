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

/// Index slices and vectors of `$element` by `$id` (which has an `index`
/// method), so `table[id]` names its key type and an ID of another table
/// does not compile. Invoke it in the crate defining `$id` or `$element`.
/// Integer indexing stays available for positional loops.
#[macro_export]
macro_rules! id_indexes {
    ($id:ty => $element:ty) => {
        impl ::std::ops::Index<$id> for [$element] {
            type Output = $element;
            #[inline(always)]
            fn index(&self, id: $id) -> &$element {
                &self[id.index()]
            }
        }
        impl ::std::ops::IndexMut<$id> for [$element] {
            #[inline(always)]
            fn index_mut(&mut self, id: $id) -> &mut $element {
                &mut self[id.index()]
            }
        }
        impl ::std::ops::Index<$id> for ::std::vec::Vec<$element> {
            type Output = $element;
            #[inline(always)]
            fn index(&self, id: $id) -> &$element {
                &self[id.index()]
            }
        }
        impl ::std::ops::IndexMut<$id> for ::std::vec::Vec<$element> {
            #[inline(always)]
            fn index_mut(&mut self, id: $id) -> &mut $element {
                &mut self[id.index()]
            }
        }
    };
}

/// A `u32` that is never `u32::MAX`. `Option<NonMaxU32>` keeps four bytes,
/// as the `u32::MAX` sentinel did, but a reader must decide the `None` case
/// instead of indexing with the sentinel. The value is stored inverted, so
/// each conversion costs one `not`.
#[repr(transparent)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct NonMaxU32(std::num::NonZeroU32);

impl NonMaxU32 {
    #[inline]
    pub const fn new(value: u32) -> Option<Self> {
        match std::num::NonZeroU32::new(!value) {
            Some(inverted) => Some(Self(inverted)),
            None => None,
        }
    }
    #[inline]
    pub const fn get(self) -> u32 {
        !self.0.get()
    }
    #[inline]
    pub const fn index(self) -> usize {
        self.get() as usize
    }
    /// The encoding that used `u32::MAX` for none, as stored records keep it.
    #[inline]
    pub const fn encode(value: Option<Self>) -> u32 {
        match value {
            Some(value) => value.get(),
            None => u32::MAX,
        }
    }
}

impl std::fmt::Debug for NonMaxU32 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.get().fmt(formatter)
    }
}

impl Ord for NonMaxU32 {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.get().cmp(&other.get())
    }
}

impl PartialOrd for NonMaxU32 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<NonMaxU32>>()];

#[cfg(test)]
mod tests {
    crate::define_u32_id! {
        pub struct TestId;
    }

    #[test]
    fn generated_ids_reject_indices_beyond_u32() {
        assert_eq!(TestId::try_from_usize(u32::MAX as usize).map(TestId::get), Some(u32::MAX));
        assert_eq!(TestId::try_from_usize(u32::MAX as usize + 1), None);
        // The unchecked constructors agree with the checked one.
        assert_eq!(TestId::from_u32(9), TestId::try_from_usize(9).unwrap());
        assert_eq!(TestId::from_usize_unchecked(11).index(), 11);
    }

    #[test]
    fn non_max_values_round_trip_and_order_by_value() {
        use super::NonMaxU32;
        assert_eq!(NonMaxU32::new(u32::MAX), None);
        for value in [0, 1, 7, u32::MAX - 1] {
            let wrapped = NonMaxU32::new(value).unwrap();
            assert_eq!(wrapped.get(), value);
            assert_eq!(NonMaxU32::new(NonMaxU32::encode(Some(wrapped))), Some(wrapped));
        }
        assert_eq!(NonMaxU32::encode(None), u32::MAX);
        assert!(NonMaxU32::new(1) < NonMaxU32::new(2));
    }
}
