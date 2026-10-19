use bald_macho_ids::DylibOrdinal;

pub type DiagnosticResult<T> = std::result::Result<T, bald_error::Diagnostic>;

#[cold]
pub fn invariant(message: impl Into<String>) -> bald_error::Diagnostic {
    bald_error::Diagnostic::new(bald_error::ErrorKind::InternalInvariant, message)
}

#[cold]
pub fn unsupported(message: impl Into<String>) -> bald_error::Diagnostic {
    bald_error::Diagnostic::new(bald_error::ErrorKind::UnsupportedFeature, message)
}

/// Rebase/bind targets are runtime offsets from the image base, not vmaddrs.
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
/// arm64e userland: the same chain walk, but every slot carries pointer
/// AUTHENTICATION metadata and `next` is one bit narrower. What ld64 emits
/// for `-arch arm64e`, and what dyld requires there — an arm64e image cannot
/// use the plain 64-bit format, because there would be nowhere to put the key
/// and discriminator a PAC-signed pointer needs. Format 12 is dyld's
/// `DYLD_CHAINED_PTR_ARM64E_USERLAND24`, whose binds carry a 24-bit ordinal.
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 12;
/// `dyld_chained_import`: ordinal + weak flag + name offset, packed in 32 bits.
pub const DYLD_CHAINED_IMPORT: u32 = 1;
/// As above plus a separate `int32` addend, for binds whose addend does not
/// fit the 8 bits the packed pointer record allows.
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
/// A 16-byte import record with a 16-bit ordinal, 32-bit name offset and
/// 64-bit addend, used when the compact addend record cannot represent one.
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;
/// A page with no fixups at all.
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
/// The high bit in a page start denotes an overflow list, which this encoder
/// does not emit. Direct chain starts must therefore leave it clear.
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;

/// One fixup site, addressed by its runtime offset from the image base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// Offset of the pointer slot from the image base.
    pub offset: u64,
    pub kind: FixupKind,
    /// Pointer-authentication metadata, on arm64e. `None` everywhere else,
    /// and on an arm64e slot the compiler did not ask to be signed.
    pub auth: Option<Auth>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FixupKind {
    /// Points at something in this image; `target` is a runtime offset.
    Rebase { target: u64 },
    /// Bound by dyld to `import` (an index into the imports table).
    Bind { import: ImportId, addend: i64 },
}

/// Index into the caller-provided [`Import`] table.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ImportId(u32);

impl ImportId {
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Index into the encoded import-record table. One input import can produce
/// several records when its fixups carry different out-of-line addends.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct ImportRecordId(u32);

impl ImportRecordId {
    pub fn new(index: u32) -> Self {
        Self(index)
    }

    fn raw(self) -> u32 {
        self.0
    }
}

/// The identity domains are resolved before packing a pointer. This private
/// type makes it impossible for the encoder to mistake an input import id for
/// the record ordinal dyld expects in the pointer field.
#[derive(Clone, Copy)]
pub enum PreparedFixupKind {
    Rebase { target: u64 },
    Bind { record: ImportRecordId, addend: i64 },
}

/// The pointer-authentication metadata an arm64e slot carries.
///
/// dyld signs the pointer it writes with `key`, mixing in `diversity` and —
/// when `addr_div` is set — the address of the slot itself, so a signed
/// pointer copied elsewhere no longer authenticates. The compiler chooses all
/// three; the linker only carries them from the relocation to the chain.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Auth {
    key: u8,
    diversity: u16,
    addr_div: bool,
}

/// A segment the fixups blob must describe, in load-command order.
pub struct SegmentSpan {
    /// Runtime offset of the segment from the image base.
    pub offset: u64,
    /// Segment size in memory, used only to size the page-start array.
    pub size: u64,
    /// Where the segment's data starts in the file, which a segment after
    /// one with zerofill sections has lower than its runtime offset.
    pub file_offset: u64,
}

/// An imported symbol, in the order the `Bind` fixups index it.
pub struct Import {
    pub name: Vec<u8>,
    /// 1-based `LC_LOAD_DYLIB` index, or a negative special ordinal.
    pub lib_ordinal: DylibOrdinal,
    pub weak: bool,
}

/// Pack a fixup into its 64-bit slot value. `next` is a 4-byte stride.
///
/// ```text
///   rebase: target:36  high8:8  reserved:7  next:12  bind:1 (0)
///   bind:   ordinal:24 addend:8 reserved:19 next:12  bind:1 (1)
/// ```
pub fn pack(kind: PreparedFixupKind, next: u64) -> DiagnosticResult<u64> {
    Ok(match kind {
        // `high8` is not padding: the format splits a rebase target into 36
        // low bits and the TOP BYTE, because a pointer may carry a tag there.
        // libc++ puts one in `type_info::__type_name` to mark a name as
        // non-unique, and dropping it makes `typeid(a) == typeid(b)` compare
        // pointers where it should compare strings — which aborts gmock's
        // checked downcast and, before that, silently changes what RTTI means.
        PreparedFixupKind::Rebase { target } => {
            let high8 = (target >> 56) & 0xFF;
            rebase_target_fits(target, 36)?;
            (target & 0xF_FFFF_FFFF) | (high8 << 36) | (next << 51)
        }
        PreparedFixupKind::Bind { record, addend } => {
            // `cast_unsigned` preserves the two's-complement bit pattern; the
            // mask selects the signed/unsigned inline field used by dyld.
            let a = addend.cast_unsigned() & 0xFF;
            (u64::from(record.raw()) & 0xFF_FFFF) | (a << 24) | (next << 51) | (1 << 63)
        }
    })
}

/// A rebase target is a runtime offset with `bits` low bits and, outside
/// an authenticated slot, a top-byte tag: anything between is lost, as for
/// a pointer below the image base, whose offset wraps.
fn rebase_target_fits(target: u64, bits: u32) -> DiagnosticResult<()> {
    let between = target & ((1 << 56) - 1);
    if between >> bits != 0 {
        return Err(unsupported(format!(
            "chained rebase target {target:#x} does not fit the pointer format's \
             {bits}-bit offset"
        )));
    }
    Ok(())
}

/// The arm64e layouts. Different from the plain 64-bit ones in every field
/// that matters: `next` is 11 bits rather than 12, `bind` moves to bit 62 to
/// make room for `auth` at 63, and an authenticated slot spends its upper half
/// on the key and discriminator instead of on the target or the addend.
pub fn pack_arm64e(
    kind: PreparedFixupKind,
    auth: Option<Auth>,
    next: u64,
) -> DiagnosticResult<u64> {
    let tail = (next << 51) | ((matches!(kind, PreparedFixupKind::Bind { .. }) as u64) << 62);
    Ok(match (kind, auth) {
        // As above: arm64e keeps 43 low bits and the same top byte, at 43.
        (PreparedFixupKind::Rebase { target }, None) => {
            let high8 = (target >> 56) & 0xFF;
            rebase_target_fits(target, 43)?;
            (target & 0x7FF_FFFF_FFFF) | (high8 << 43) | tail
        }
        (PreparedFixupKind::Bind { record, addend }, None) => {
            let a = addend.cast_unsigned() & 0x7_FFFF;
            (u64::from(record.raw()) & 0xFF_FFFF) | (a << 32) | tail
        }
        // 32 bits of target and no top byte: dyld signs the pointer, and
        // the signature takes the bits a tag would.
        (PreparedFixupKind::Rebase { target }, Some(au)) => {
            if target >> 32 != 0 {
                return Err(unsupported(format!(
                    "authenticated chained rebase target {target:#x} does not fit 32 bits"
                )));
            }
            target | auth_bits(au) | tail
        }
        // An authenticated bind has no addend field: the space is the
        // discriminator. dyld signs whatever the symbol resolves to.
        (PreparedFixupKind::Bind { record, .. }, Some(au)) => {
            (u64::from(record.raw()) & 0xFF_FFFF) | auth_bits(au) | tail
        }
    })
}

/// An authenticated arm64e slot's upper half: discriminator, address
/// diversity, key, and the `auth` bit.
fn auth_bits(au: Auth) -> u64 {
    ((au.diversity as u64) << 32)
        | ((au.addr_div as u64) << 48)
        | ((au.key as u64 & 3) << 49)
        | (1 << 63)
}

pub fn inline_bind_addend_fits(arm64e: bool, auth: Option<Auth>, addend: i64) -> bool {
    if !arm64e {
        return (0..=0xff).contains(&addend);
    }
    if auth.is_some() {
        return addend == 0;
    }
    (-(1 << 18)..(1 << 18)).contains(&addend)
}

/// Read the signing scheme out of an ARM64_RELOC_AUTHENTICATED_POINTER field.
///
/// The slot arrives carrying the scheme in its top half and the addend in its
/// bottom: bits 0..31 the addend, 32..47 the discriminator, 48
/// address-diversity, 49..50 the key. None of it survives into the image —
/// the chained record replaces the whole word — so it has to be lifted out of
/// the INPUT before relocation overwrites the slot.
pub fn decode_auth(field: u64) -> (Auth, i64) {
    (
        Auth {
            key: ((field >> 49) & 3) as u8,
            diversity: ((field >> 32) & 0xFFFF) as u16,
            addr_div: (field >> 48) & 1 == 1,
        },
        i64::from(((field & 0xFFFF_FFFF) as u32).cast_signed()),
    )
}

/// Encode a validated signed ordinal in the format's low eight bits.
pub fn ordinal8_bits(ordinal: DylibOrdinal) -> u8 {
    ordinal.raw().to_le_bytes()[0]
}

/// Encode a validated signed ordinal in the format's low sixteen bits.
pub fn ordinal16_bits(ordinal: DylibOrdinal) -> u16 {
    let bytes = ordinal.raw().to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_ordinals_keep_their_twos_complement_bits() {
        assert_eq!(ordinal8_bits(DylibOrdinal::from_raw(-1)), 0xff);
        assert_eq!(ordinal8_bits(DylibOrdinal::from_raw(-15)), 0xf1);
        assert_eq!(ordinal16_bits(DylibOrdinal::from_raw(-1)), 0xffff);
        assert_eq!(ordinal16_bits(DylibOrdinal::from_raw(-15)), 0xfff1);
    }

    #[test]
    fn arm64e_binds_carry_a_24_bit_ordinal() {
        let bind = PreparedFixupKind::Bind {
            record: ImportRecordId::new(0x12_3456),
            addend: 0,
        };
        let auth = Some(Auth::default());
        assert_eq!(pack_arm64e(bind, None, 0).unwrap() & 0xFFFF_FFFF, 0x12_3456);
        assert_eq!(pack_arm64e(bind, auth, 0).unwrap() & 0xFFFF_FFFF, 0x12_3456);
    }

    #[test]
    fn rebase_targets_must_fit_their_field() {
        let rebase = |target| PreparedFixupKind::Rebase { target };
        // The top byte travels as high8; the bits between have no field.
        let tagged = 0xab00_0000_0000_4000;
        assert_eq!(pack(rebase(tagged), 0).unwrap(), 0xab << 36 | 0x4000);
        assert!(pack(rebase(1 << 36), 0).is_err());
        // A pointer below the image base: its offset wraps.
        assert!(pack(rebase(0u64.wrapping_sub(8)), 0).is_err());
        assert!(pack_arm64e(rebase(1 << 42), None, 0).is_ok());
        assert!(pack_arm64e(rebase(1 << 43), None, 0).is_err());
        let auth = Some(Auth::default());
        assert!(pack_arm64e(rebase(0xffff_ffff), auth, 0).is_ok());
        assert!(pack_arm64e(rebase(1 << 32), auth, 0).is_err());
        assert!(pack_arm64e(rebase(tagged), auth, 0).is_err());
    }
}
