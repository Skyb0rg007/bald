//! Byte order, chosen at run time ([`Endian`]) or at compile time
//! ([`ByteOrder`]), for every fixed-width integer ([`Int`]).
//!
//! Compile-time orders cost nothing: every method is `#[inline(always)]` and
//! branches only on the constant [`ByteOrder::ENDIAN`], so a little-endian
//! instantiation is exactly a native load or store.

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

mod sealed {
    pub trait Sealed {}
}

/// A fixed-width integer that can be stored in either byte order.
pub trait Int: Copy + sealed::Sealed {
    /// The integer's bytes: `[u8; size_of::<Self>()]`.
    type Bytes: Copy + AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
    const SIZE: usize;
    fn from_bytes(bytes: Self::Bytes, endian: Endian) -> Self;
    fn to_bytes(self, endian: Endian) -> Self::Bytes;
}

macro_rules! int {
    ($($ty:ty),+) => {$(
        impl sealed::Sealed for $ty {}
        impl Int for $ty {
            type Bytes = [u8; size_of::<$ty>()];
            const SIZE: usize = size_of::<$ty>();
            #[inline(always)]
            fn from_bytes(bytes: Self::Bytes, endian: Endian) -> Self {
                match endian {
                    Endian::Little => Self::from_le_bytes(bytes),
                    Endian::Big => Self::from_be_bytes(bytes),
                }
            }
            #[inline(always)]
            fn to_bytes(self, endian: Endian) -> Self::Bytes {
                match endian {
                    Endian::Little => self.to_le_bytes(),
                    Endian::Big => self.to_be_bytes(),
                }
            }
        }
    )+};
}

int!(u16, u32, u64, i16, i32, i64);

impl Endian {
    /// Read a `T` at `at`, or `None` when it does not fit in `data`.
    #[inline(always)]
    pub fn read<T: Int>(self, data: &[u8], at: usize) -> Option<T> {
        let raw = data.get(at..at.checked_add(T::SIZE)?)?.try_into().ok()?;
        Some(T::from_bytes(raw, self))
    }

    #[inline(always)]
    pub fn bytes<T: Int>(self, value: T) -> T::Bytes {
        value.to_bytes(self)
    }

    #[inline]
    pub fn read16(self, data: &[u8], at: usize) -> Option<u16> {
        self.read(data, at)
    }

    #[inline]
    pub fn read32(self, data: &[u8], at: usize) -> Option<u32> {
        self.read(data, at)
    }

    #[inline]
    pub fn read64(self, data: &[u8], at: usize) -> Option<u64> {
        self.read(data, at)
    }

    #[inline]
    pub fn bytes16(self, value: u16) -> [u8; 2] {
        self.bytes(value)
    }

    #[inline]
    pub fn bytes32(self, value: u32) -> [u8; 4] {
        self.bytes(value)
    }

    #[inline]
    pub fn bytes64(self, value: u64) -> [u8; 8] {
        self.bytes(value)
    }
}

/// A byte order fixed at compile time. Code generic over it is instantiated
/// once per order, with no byte-order branches left in either copy.
///
/// `get*` and `put*` access the front of the slice and `*_at` an offset,
/// panicking when the field does not fit, like indexing; `read` is checked.
pub trait ByteOrder: Copy + 'static {
    const ENDIAN: Endian;
    const BIG: bool = matches!(Self::ENDIAN, Endian::Big);

    #[inline(always)]
    fn get<T: Int>(b: &[u8]) -> T {
        let Ok(raw) = b[..T::SIZE].try_into() else { unreachable!() };
        T::from_bytes(raw, Self::ENDIAN)
    }

    #[inline(always)]
    fn put<T: Int>(b: &mut [u8], v: T) {
        b[..T::SIZE].copy_from_slice(v.to_bytes(Self::ENDIAN).as_ref());
    }

    /// Read a `T` at `at`; panics when it does not fit, like indexing.
    #[inline(always)]
    fn get_at<T: Int>(b: &[u8], at: usize) -> T {
        let Ok(raw) = b[at..at + T::SIZE].try_into() else { unreachable!() };
        T::from_bytes(raw, Self::ENDIAN)
    }

    /// Store `v` at `at`; panics when it does not fit, like indexing.
    #[inline(always)]
    fn put_at<T: Int>(b: &mut [u8], at: usize, v: T) {
        b[at..at + T::SIZE].copy_from_slice(v.to_bytes(Self::ENDIAN).as_ref());
    }

    /// Read a `T` at `at`, or `None` when it does not fit in `data`.
    #[inline(always)]
    fn read<T: Int>(data: &[u8], at: usize) -> Option<T> {
        Self::ENDIAN.read(data, at)
    }

    // Narrow fields index each byte, as the per-target readers these
    // replaced did, so their callers compile exactly as before.
    #[inline(always)]
    fn get16(b: &[u8]) -> u16 {
        u16::from_bytes([b[0], b[1]], Self::ENDIAN)
    }
    #[inline(always)]
    fn get32(b: &[u8]) -> u32 {
        u32::from_bytes([b[0], b[1], b[2], b[3]], Self::ENDIAN)
    }
    #[inline(always)]
    fn get64(b: &[u8]) -> u64 {
        Self::get(b)
    }
    #[inline(always)]
    fn put16(b: &mut [u8], v: u16) {
        Self::put(b, v);
    }
    #[inline(always)]
    fn put32(b: &mut [u8], v: u32) {
        Self::put(b, v);
    }
    #[inline(always)]
    fn put64(b: &mut [u8], v: u64) {
        Self::put(b, v);
    }
}

/// A compile-time byte order selected by a `const BIG: bool`, for code
/// already generic over one: `Order::<BE>::get32(b)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Order<const BIG: bool>;

impl<const BIG: bool> ByteOrder for Order<BIG> {
    const ENDIAN: Endian = if BIG { Endian::Big } else { Endian::Little };
}

pub type Le = Order<false>;
pub type Be = Order<true>;

#[cfg(test)]
mod tests {
    use super::{Be, ByteOrder, Endian, Le};

    #[test]
    fn orders_round_trip_every_width() {
        let mut b = [0u8; 8];
        Be::put32(&mut b, 0x0102_0304);
        assert_eq!(b[..4], [1, 2, 3, 4]);
        assert_eq!(Le::get32(&b), 0x0403_0201);
        Le::put::<i16>(&mut b, -2);
        assert_eq!(Le::get::<i16>(&b), -2);
        Be::put64(&mut b, u64::MAX - 1);
        assert_eq!(Be::get64(&b), u64::MAX - 1);
        assert_eq!(Be::read::<u16>(&b, 6), Some(0xfffe));
        Le::put_at::<u16>(&mut b, 2, 0xabcd);
        assert_eq!(Le::get_at::<u16>(&b, 2), 0xabcd);
        assert_eq!(Be::read::<u16>(&b, 7), None);
        assert_eq!(Endian::Big.read32(&b, usize::MAX), None);
        const { assert!(Be::BIG && !Le::BIG) };
    }
}
