//! Fixed-size records the layout hands to the output writers: GNU
//! properties, AArch64 veneers and PT_NOTE segments.

/// One merged GNU property, including the 16-byte AArch64 PAuth core identity.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GnuProperty {
    pub kind: u32,
    pub value: u32,
    pub upper: u32,
    pub size: u32,
    /// Second 64-bit payload word for AArch64 PAuth core info.
    pub tail: u64,
}

impl GnuProperty {
    #[inline]
    pub const fn new(kind: u32, value: u32) -> Self {
        Self {
            kind,
            value,
            upper: 0,
            size: 4,
            tail: 0,
        }
    }

    /// Encode the record into its class-aligned, zero-padded output slice.
    pub fn encode_into(&self, out: &mut [u8], big: bool) {
        out.fill(0);
        let word = |value: u32| {
            if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        out[..4].copy_from_slice(&word(self.kind));
        out[4..8].copy_from_slice(&word(self.size));
        if self.size >= 8 {
            let (first, second) = if big {
                (self.upper, self.value)
            } else {
                (self.value, self.upper)
            };
            out[8..12].copy_from_slice(&word(first));
            out[12..16].copy_from_slice(&word(second));
            if self.size == 16 {
                let tail = if big {
                    self.tail.to_be_bytes()
                } else {
                    self.tail.to_le_bytes()
                };
                out[16..24].copy_from_slice(&tail);
            }
        } else if self.size != 0 {
            out[8..12].copy_from_slice(&word(self.value));
        }
    }

    pub fn encoded_size(&self, elf32: bool) -> u64 {
        8 + u64::from(self.size).next_multiple_of(if elf32 { 4 } else { 8 })
    }
}

const _: [(); 24] = [(); std::mem::size_of::<GnuProperty>()];

/// One AArch64 range-extension veneer and its final branch target.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Veneer {
    pub address: u64,
    pub target: u64,
    /// The index of the output section holding it, or `u32::MAX` for the
    /// executable one at `address`. OVERLAY members share addresses, so a
    /// veneer in one is found by its section.
    pub section: u32,
}

impl Veneer {
    #[inline]
    pub const fn new(address: u64, target: u64) -> Self {
        Self {
            address,
            target,
            section: u32::MAX,
        }
    }

    /// This veneer, held by output section `section`.
    #[inline]
    #[must_use]
    pub const fn in_section(self, section: usize) -> Self {
        Self {
            section: section as u32,
            ..self
        }
    }
}

const _: [(); 24] = [(); std::mem::size_of::<Veneer>()];

/// One contiguous run of ELF note sections emitted as a PT_NOTE segment.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteSegment {
    pub offset: u64,
    pub address: u64,
    pub size: u64,
    pub align: u64,
}

impl NoteSegment {
    #[inline]
    pub const fn new(offset: u64, address: u64, size: u64, align: u64) -> Self {
        Self {
            offset,
            address,
            size,
            align,
        }
    }
}

const _: [(); 32] = [(); std::mem::size_of::<NoteSegment>()];
