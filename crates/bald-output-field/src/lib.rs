//! Checked, allocation-free capabilities for binary output fields.
//!
//! A [`Field`] binds the bounds proof to the exact mutable bytes it permits a
//! writer to access. Relocation implementations can therefore validate once,
//! perform infallible endian reads and writes, and never rely on a distant
//! check to justify slicing or `try_into().unwrap()`.

#![no_std]
#![forbid(unsafe_code)]

/// Exclusive access to one checked, fixed-width output field.
pub struct Field<'a, const N: usize> {
    bytes: &'a mut [u8; N],
}

impl<'a, const N: usize> Field<'a, N> {
    /// Bind the field at `offset`, rejecting overflow and truncated output.
    #[inline(always)]
    pub fn at(output: &'a mut [u8], offset: usize) -> Option<Self> {
        let end = offset.checked_add(N)?;
        Some(Self {
            bytes: output.get_mut(offset..end)?.try_into().ok()?,
        })
    }

    /// Bind an already isolated field only when its width is exact.
    #[inline(always)]
    pub fn from_bytes(bytes: &'a mut [u8]) -> Option<Self> {
        Some(Self {
            bytes: bytes.try_into().ok()?,
        })
    }

    #[inline(always)]
    pub const fn bytes(&self) -> &[u8; N] {
        self.bytes
    }

    #[inline(always)]
    pub fn write_bytes(&mut self, bytes: [u8; N]) {
        *self.bytes = bytes;
    }
}

macro_rules! field_accessors {
    ($width:literal, $unsigned:ty, $signed:ty) => {
        impl Field<'_, $width> {
            #[inline(always)]
            pub fn read_le(&self) -> $unsigned {
                <$unsigned>::from_le_bytes(*self.bytes)
            }

            #[inline(always)]
            pub fn read_signed_le(&self) -> $signed {
                <$signed>::from_le_bytes(*self.bytes)
            }

            #[inline(always)]
            pub fn write_le(&mut self, value: $unsigned) {
                *self.bytes = value.to_le_bytes();
            }

            #[inline(always)]
            pub fn write_signed_le(&mut self, value: $signed) {
                *self.bytes = value.to_le_bytes();
            }
        }
    };
}

field_accessors!(2, u16, i16);
field_accessors!(4, u32, i32);
field_accessors!(8, u64, i64);

/// Exclusive access to a checked little-endian field whose width is selected
/// by the input format.
pub enum LeField<'a> {
    U8(&'a mut u8),
    U16(Field<'a, 2>),
    U32(Field<'a, 4>),
    U64(Field<'a, 8>),
}

impl<'a> LeField<'a> {
    #[inline(always)]
    pub fn at(output: &'a mut [u8], offset: usize, width: usize) -> Option<Self> {
        match width {
            1 => Some(Self::U8(output.get_mut(offset)?)),
            2 => Some(Self::U16(Field::at(output, offset)?)),
            4 => Some(Self::U32(Field::at(output, offset)?)),
            8 => Some(Self::U64(Field::at(output, offset)?)),
            _ => None,
        }
    }

    #[inline(always)]
    pub fn read(&self) -> u64 {
        match self {
            Self::U8(byte) => u64::from(**byte),
            Self::U16(field) => u64::from(field.read_le()),
            Self::U32(field) => u64::from(field.read_le()),
            Self::U64(field) => field.read_le(),
        }
    }

    #[inline(always)]
    pub fn read_signed(&self) -> i64 {
        match self {
            Self::U8(byte) => i64::from((**byte).cast_signed()),
            Self::U16(field) => i64::from(field.read_signed_le()),
            Self::U32(field) => i64::from(field.read_signed_le()),
            Self::U64(field) => field.read_signed_le(),
        }
    }

    #[inline(always)]
    pub fn write(&mut self, value: u64) {
        match self {
            Self::U8(byte) => **byte = value.to_le_bytes()[0],
            Self::U16(field) => field.write_le(value as u16),
            Self::U32(field) => field.write_le(value as u32),
            Self::U64(field) => field.write_le(value),
        }
    }

    #[inline(always)]
    pub fn write_signed(&mut self, value: i64) {
        self.write(value.cast_unsigned());
    }

    #[inline(always)]
    pub const fn width(&self) -> usize {
        match self {
            Self::U8(_) => 1,
            Self::U16(_) => 2,
            Self::U32(_) => 4,
            Self::U64(_) => 8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Field, LeField};

    #[test]
    fn fixed_field_checks_once_and_round_trips() {
        let mut output = [0u8; 7];
        let mut field = Field::<4>::at(&mut output, 2).unwrap();
        field.write_signed_le(-17);
        assert_eq!(field.read_signed_le(), -17);
        assert!(Field::<4>::at(&mut output, 4).is_none());
    }

    #[test]
    fn dynamic_field_rejects_invalid_widths_and_bounds() {
        let mut output = [0u8; 8];
        assert!(LeField::at(&mut output, 0, 3).is_none());
        assert!(LeField::at(&mut output, 4, 8).is_none());
        let mut field = LeField::at(&mut output, 0, 8).unwrap();
        field.write(0x1020_3040_5060_7080);
        assert_eq!(field.read(), 0x1020_3040_5060_7080);
    }
}
