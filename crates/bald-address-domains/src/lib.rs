//! Output coordinates that must not mix: a section's run-time address, its
//! load address and its file position are all `u64`, and D7's repairs were
//! each a value of one used as another. Each is a distinct transparent type
//! here. A coordinate plus a length is the same coordinate; two coordinates
//! of one domain differ by a length; anything across domains needs `get`.
//! Arithmetic matches `u64`'s (checked in debug builds, wrapping in release)
//! unless a method names another policy.

macro_rules! coordinate {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[repr(transparent)]
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(u64);

        impl $name {
            #[inline(always)]
            pub const fn new(value: u64) -> Self {
                Self(value)
            }
            #[inline(always)]
            pub const fn get(self) -> u64 {
                self.0
            }
            #[inline(always)]
            pub const fn checked_add(self, length: u64) -> Option<Self> {
                match self.0.checked_add(length) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }
            #[inline(always)]
            pub const fn wrapping_add(self, length: u64) -> Self {
                Self(self.0.wrapping_add(length))
            }
            #[inline(always)]
            pub const fn wrapping_sub(self, length: u64) -> Self {
                Self(self.0.wrapping_sub(length))
            }
            #[inline(always)]
            pub const fn checked_sub(self, length: u64) -> Option<Self> {
                match self.0.checked_sub(length) {
                    Some(value) => Some(Self(value)),
                    None => None,
                }
            }
            #[inline(always)]
            pub const fn saturating_sub(self, length: u64) -> Self {
                Self(self.0.saturating_sub(length))
            }
            /// The length from `base` up to `self`, or zero below it.
            #[inline(always)]
            pub const fn saturating_since(self, base: Self) -> u64 {
                self.0.saturating_sub(base.0)
            }
            /// The length from `base` up to `self`, if `self` is not below it.
            #[inline(always)]
            pub const fn checked_since(self, base: Self) -> Option<u64> {
                self.0.checked_sub(base.0)
            }
        }

        impl std::ops::Add<u64> for $name {
            type Output = Self;
            #[inline(always)]
            fn add(self, length: u64) -> Self {
                Self(self.0 + length)
            }
        }

        impl std::ops::AddAssign<u64> for $name {
            #[inline(always)]
            fn add_assign(&mut self, length: u64) {
                self.0 += length;
            }
        }

        impl std::ops::SubAssign<u64> for $name {
            #[inline(always)]
            fn sub_assign(&mut self, length: u64) {
                self.0 -= length;
            }
        }

        impl std::ops::Sub<u64> for $name {
            type Output = Self;
            #[inline(always)]
            fn sub(self, length: u64) -> Self {
                Self(self.0 - length)
            }
        }

        impl std::ops::Sub for $name {
            type Output = u64;
            #[inline(always)]
            fn sub(self, base: Self) -> u64 {
                self.0 - base.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(&self.0, formatter)
            }
        }

        impl std::fmt::LowerHex for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::LowerHex::fmt(&self.0, formatter)
            }
        }

        const _: [(); 8] = [(); std::mem::size_of::<$name>()];
    };
}

coordinate! {
    /// A load (physical) address: where the loader or a flash tool puts the
    /// bytes, as opposed to where they run.
    Lma
}

coordinate! {
    /// A byte position in the output file.
    FileOffset
}

/// A file position indexes the output's bytes.
impl TryFrom<FileOffset> for usize {
    type Error = std::num::TryFromIntError;
    #[inline(always)]
    fn try_from(offset: FileOffset) -> Result<Self, Self::Error> {
        usize::try_from(offset.0)
    }
}

impl Lma {
    /// The load address of a section loaded where it runs: its run-time
    /// address, the default without an `AT`.
    #[inline(always)]
    pub const fn at_vma(vma: u64) -> Self {
        Self(vma)
    }
}

#[cfg(test)]
mod tests;
