//! The bit-packed facts of an output section, each one byte, behind named
//! accessors so that no caller spells a bit position.

/// Input hosts and generated loader slots sharing an output section.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HostedInputs(u8);

impl HostedInputs {
    pub const NONE: Self = Self(0);
    pub fn set_combined_tail(&mut self, tail: bool) {
        self.0 = (self.0 & !128) | (u8::from(tail) << 7);
    }
    pub const fn combined_tail(self) -> bool {
        self.0 & 128 != 0
    }
    /// A distinct orphan output created for a unique input.
    pub fn set_unique(&mut self) {
        self.0 |= 64;
    }
    pub const fn unique(self) -> bool {
        self.0 & 64 != 0
    }
    /// Ordinary input sections.
    pub const ORDINARY: Self = Self(1);
    /// Script-merged fragments, whose placements name fragment maps instead
    /// of this output section.
    pub const MERGED: Self = Self(2);
    const CLEARED: u8 = 4;
    const BOUNDARY: u8 = 8;
    const LAZY_BINDING_SLOTS: u8 = 16;
    /// Generated PLT slots share this section and may be written after startup.
    #[inline]
    pub fn set_lazy_binding_slots(&mut self, value: bool) {
        self.0 = (self.0 & !Self::LAZY_BINDING_SLOTS) | (u8::from(value) << 4);
    }
    #[inline]
    pub const fn lazy_binding_slots(self) -> bool {
        self.0 & Self::LAZY_BINDING_SLOTS != 0
    }
    pub fn set_boundary(&mut self, value: bool) {
        self.0 = (self.0 & !Self::BOUNDARY) | (u8::from(value) << 3);
    }
    pub const fn boundary(self) -> bool {
        self.0 & Self::BOUNDARY != 0
    }

    /// Raw INFO/COPY contents are emitted by binary, not HEX/S-record output.
    pub fn set_binary_only(&mut self, value: bool) {
        self.0 = (self.0 & !32) | (u8::from(value) << 5);
    }
    pub const fn binary_only(self) -> bool {
        self.0 & 32 != 0
    }
    /// Hosts ordinary inputs, merged fragments or both.
    #[inline]
    pub const fn any(self) -> bool {
        self.0 & (Self::ORDINARY.0 | Self::MERGED.0) != 0
    }
    #[inline]
    pub const fn merged(self) -> bool {
        self.0 & Self::MERGED.0 != 0
    }
    #[inline]
    pub fn add_ordinary(&mut self) {
        self.0 |= Self::ORDINARY.0;
    }
    #[inline]
    pub fn add_merged(&mut self) {
        self.0 |= Self::MERGED.0;
    }
    /// NOLOAD clears every input's contents, including file-backed hosts.
    /// Only an output that hosts inputs records it.
    #[inline]
    pub fn set_cleared(&mut self, cleared: bool) {
        self.0 = (self.0 & !Self::CLEARED) | (u8::from(cleared && self.any()) << 2);
    }
    #[inline]
    pub const fn cleared(self) -> bool {
        self.0 & Self::CLEARED != 0
    }
}

/// What a linker-generated or metadata section's producer recorded.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackendMetadata(u8);

impl BackendMetadata {
    pub const NONE: Self = Self(0);
    // A description with no producer uses the otherwise disjoint pair of flags.
    const DEFAULT_DESCRIPTION: u8 = 192;
    pub fn default_description(alignment: u64) -> Self {
        Self(
            Self::DEFAULT_DESCRIPTION
                | if alignment == 0 {
                    0
                } else {
                    Self::log2_plus_one(alignment)
                },
        )
    }
    pub const fn description_alignment(self) -> Option<u64> {
        if self.0 & 192 == Self::DEFAULT_DESCRIPTION {
            let bits = self.0 & 63;
            Some(if bits == 0 { 0 } else { 1 << (bits - 1) })
        } else {
            None
        }
    }

    /// A generated section's alignment, and whether its own payload is
    /// empty (even if ordinary inputs are hosted).
    #[inline]
    pub fn generated(alignment: u64, empty: bool) -> Self {
        Self(Self::log2_plus_one(alignment) | (u8::from(empty) << 6))
    }
    /// A metadata section's alignment, and whether its property payload was
    /// originally PROGBITS.
    #[inline]
    pub fn metadata(alignment: u64, progbits_property: bool) -> Self {
        Self(Self::log2_plus_one(alignment) | (u8::from(progbits_property) << 7))
    }
    #[inline]
    fn log2_plus_one(alignment: u64) -> u8 {
        alignment.trailing_zeros() as u8 + 1
    }
    /// Whether a producer recorded anything.
    #[inline]
    pub const fn produced(self) -> bool {
        self.0 != 0 && self.0 & 192 != Self::DEFAULT_DESCRIPTION
    }
    #[inline]
    pub const fn alignment(self) -> Option<u64> {
        if !self.produced() {
            None
        } else {
            Some(1 << ((self.0 & 63) - 1))
        }
    }
    #[inline]
    pub const fn empty_payload(self) -> bool {
        self.0 & 192 == 64
    }
    #[inline]
    pub const fn progbits_property(self) -> bool {
        self.0 & 192 == 128
    }
}

/// Section types a script input can record compactly; any other type
/// (SHT_DYNAMIC included) reads back as the output's own type.
const SCRIPT_INPUT_TYPES: [u32; 15] = [
    0,
    7,
    1,
    0x7000_0003,
    0x6fff_fff5,
    11,
    3,
    5,
    0x6fff_fff6,
    0x6fff_ffff,
    0x6fff_fffd,
    0x6fff_fffe,
    4,
    9,
    19,
];
const OWN_TYPE: u8 = 15;

/// How a script's inputs shape its output section: whether they are
/// allocated, the section type they record, and a sub-word SUBALIGN.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScriptInputPolicy(u8);

impl ScriptInputPolicy {
    pub const NONE: Self = Self(0);

    #[inline]
    pub const fn allocated(self) -> bool {
        self.0 & 1 != 0
    }
    /// Start recording a new plan's inputs: whether they are allocated, with
    /// no type yet. SUBALIGN stays.
    #[inline]
    pub fn restart(&mut self, allocated: bool) {
        self.0 = (self.0 & 0xc0) | u8::from(allocated);
    }
    #[inline]
    pub fn set_input_type(&mut self, kind: Option<u32>) {
        let code = kind
            .and_then(|kind| SCRIPT_INPUT_TYPES.iter().position(|value| *value == kind))
            .map_or(if kind.is_some() { OWN_TYPE } else { 0 }, |code| code as u8);
        self.0 = (self.0 & 0xc1) | (code << 1) | (u8::from(kind.is_some()) << 5);
    }
    /// The recorded input type; `own` is the output's type, which records
    /// any type the compact table lacks.
    #[inline]
    pub fn input_type(self, own: u32) -> Option<u32> {
        let code = (self.0 >> 1) & 15;
        (self.0 & 32 != 0).then(|| {
            SCRIPT_INPUT_TYPES
                .get(usize::from(code))
                .copied()
                .unwrap_or(own)
        })
    }
    /// A SUBALIGN below eight bytes caps input alignment; larger ones need
    /// no cap.
    #[inline]
    pub fn cap_subalign(&mut self, align: u64) {
        if align < 8 {
            self.0 |= (align.trailing_zeros() as u8 + 1) << 6;
        }
    }
    #[inline]
    pub const fn subalign(self) -> Option<u64> {
        match self.0 >> 6 {
            0 => None,
            cap => Some(1 << (cap - 1)),
        }
    }
}

const _: [(); 3] = [(); std::mem::size_of::<(HostedInputs, BackendMetadata, ScriptInputPolicy)>()];

#[cfg(test)]
mod tests;
