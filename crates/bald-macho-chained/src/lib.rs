//! `LC_DYLD_CHAINED_FIXUPS`, the modern replacement for the `LC_DYLD_INFO`
//! rebase/bind opcode streams.
//!
//! The classic scheme ships a bytecode program in __LINKEDIT telling dyld
//! where to write. Chained fixups instead put the information **in the data
//! itself**: every fixed-up pointer slot holds a packed record carrying either
//! a rebase target or an import ordinal, plus a `next` field giving the
//! distance to the following fixup in the same page. dyld walks one chain per
//! page. __LINKEDIT then only has to say where each chain starts.
//!
//! Layout of the blob (all offsets relative to its own start):
//!
//! ```text
//!   dyld_chained_fixups_header
//!   dyld_chained_starts_in_image      { seg_count, seg_info_offset[seg_count] }
//!     dyld_chained_starts_in_segment  { .., page_size, pointer_format, .., page_start[] }
//!   dyld_chained_import[]             { lib_ordinal:8, weak:1, name_offset:23 }
//!   symbol strings
//! ```
//!
//! Verified field-by-field against an `ld64` binary: header
//! `version=0, import_fmt=1, sym_fmt=0`, `pointer_format=6`
//! (`DYLD_CHAINED_PTR_64_OFFSET`), `page_size=0x4000` on arm64, and a
//! `seg_info_offset` of 0 for segments with no fixups.

use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

use bald_macho_ids::DylibOrdinal;

type DiagnosticResult<T> = std::result::Result<T, bald_error::Diagnostic>;

#[cold]
fn invariant(message: impl Into<String>) -> bald_error::Diagnostic {
    bald_error::Diagnostic::new(bald_error::ErrorKind::InternalInvariant, message)
}

#[cold]
fn unsupported(message: impl Into<String>) -> bald_error::Diagnostic {
    bald_error::Diagnostic::new(bald_error::ErrorKind::UnsupportedFeature, message)
}

/// Rebase/bind targets are runtime offsets from the image base, not vmaddrs.
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
/// arm64e userland: the same chain walk, but every slot carries pointer
/// AUTHENTICATION metadata and `next` is one bit narrower. What ld64 emits
/// for `-arch arm64e`, and what dyld requires there — an arm64e image cannot
/// use the plain 64-bit format, because there would be nowhere to put the key
/// and discriminator a PAC-signed pointer needs.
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
const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;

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

    fn index(self) -> usize {
        self.0 as usize
    }
}

/// Index into the encoded import-record table. One input import can produce
/// several records when its fixups carry different out-of-line addends.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct ImportRecordId(u32);

impl ImportRecordId {
    fn new(index: u32) -> Self {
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
enum PreparedFixupKind {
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
    pub key: u8,
    pub diversity: u16,
    pub addr_div: bool,
}

/// A segment the fixups blob must describe, in load-command order.
pub struct SegmentSpan {
    /// Runtime offset of the segment from the image base.
    pub offset: u64,
    /// Segment size in memory, used only to size the page-start array.
    pub size: u64,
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
fn pack(kind: PreparedFixupKind, next: u64) -> u64 {
    match kind {
        // `high8` is not padding: the format splits a rebase target into 36
        // low bits and the TOP BYTE, because a pointer may carry a tag there.
        // libc++ puts one in `type_info::__type_name` to mark a name as
        // non-unique, and dropping it makes `typeid(a) == typeid(b)` compare
        // pointers where it should compare strings — which aborts gmock's
        // checked downcast and, before that, silently changes what RTTI means.
        PreparedFixupKind::Rebase { target } => {
            let high8 = (target >> 56) & 0xFF;
            (target & 0xF_FFFF_FFFF) | (high8 << 36) | (next << 51)
        }
        PreparedFixupKind::Bind { record, addend } => {
            // `cast_unsigned` preserves the two's-complement bit pattern; the
            // mask selects the signed/unsigned inline field used by dyld.
            let a = addend.cast_unsigned() & 0xFF;
            (u64::from(record.raw()) & 0xFF_FFFF) | (a << 24) | (next << 51) | (1 << 63)
        }
    }
}

/// The arm64e layouts. Different from the plain 64-bit ones in every field
/// that matters: `next` is 11 bits rather than 12, `bind` moves to bit 62 to
/// make room for `auth` at 63, and an authenticated slot spends its upper half
/// on the key and discriminator instead of on the target or the addend.
fn pack_arm64e(kind: PreparedFixupKind, auth: Option<Auth>, next: u64) -> u64 {
    let tail = (next << 51) | ((matches!(kind, PreparedFixupKind::Bind { .. }) as u64) << 62);
    match (kind, auth) {
        // As above: arm64e keeps 43 low bits and the same top byte, at 43.
        (PreparedFixupKind::Rebase { target }, None) => {
            let high8 = (target >> 56) & 0xFF;
            (target & 0x7FF_FFFF_FFFF) | (high8 << 43) | tail
        }
        (PreparedFixupKind::Bind { record, addend }, None) => {
            let a = addend.cast_unsigned() & 0x7_FFFF;
            (u64::from(record.raw()) & 0xFFFF) | (a << 32) | tail
        }
        (PreparedFixupKind::Rebase { target }, Some(au)) => {
            (target & 0xFFFF_FFFF)
                | ((au.diversity as u64) << 32)
                | ((au.addr_div as u64) << 48)
                | ((au.key as u64 & 3) << 49)
                | tail
                | (1 << 63)
        }
        (PreparedFixupKind::Bind { record, .. }, Some(au)) => {
            // An authenticated bind has no addend field: the space is the
            // discriminator. dyld signs whatever the symbol resolves to.
            u64::from(record.raw())
                | ((au.diversity as u64) << 32)
                | ((au.addr_div as u64) << 48)
                | ((au.key as u64 & 3) << 49)
                | tail
                | (1 << 63)
        }
    }
}

fn inline_bind_addend_fits(arm64e: bool, auth: Option<Auth>, addend: i64) -> bool {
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
fn ordinal8_bits(ordinal: DylibOrdinal) -> u8 {
    ordinal.raw().to_le_bytes()[0]
}

/// Encode a validated signed ordinal in the format's low sixteen bits.
fn ordinal16_bits(ordinal: DylibOrdinal) -> u16 {
    let bytes = ordinal.raw().to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Write the chain into the image and build the __LINKEDIT blob.
///
/// `image` is the whole output; each fixup's slot is overwritten with its
/// packed record, so this must run AFTER every other writer has had its say —
/// the packed value replaces whatever address was there.
///
/// Returns the blob for `LC_DYLD_CHAINED_FIXUPS`.
pub fn build(
    image: &mut [u8],
    segments: &[SegmentSpan],
    fixups: &mut [Fixup],
    imports: &[Import],
    page_size: u64,
    // arm64e needs its own pointer format and packing; everything else uses
    // DYLD_CHAINED_PTR_64_OFFSET.
    arm64e: bool,
) -> DiagnosticResult<Vec<u8>> {
    if page_size == 0 {
        return Err(invariant("chained-fixup page size must be nonzero"));
    }
    let encoded_page_size = u16::try_from(page_size).map_err(|_| {
        unsupported(format!(
            "chained-fixup page size {page_size:#x} exceeds u16"
        ))
    })?;

    // One page_start entry per page. Besides bounding allocation for malformed
    // inputs, this is the actual on-disk limit: page_count is a u16.
    for seg in segments {
        let pages = seg.size.div_ceil(page_size);
        if pages > u64::from(u16::MAX) {
            return Err(unsupported(format!(
                "segment of {} bytes needs {pages} chained-fixup pages, exceeding u16",
                seg.size,
            )));
        }
        seg.offset.checked_add(seg.size).ok_or_else(|| {
            invariant(format!(
                "chained-fixup segment {:#x}+{:#x} overflows its address range",
                seg.offset, seg.size
            ))
        })?;
    }
    let mut segment_order: Vec<usize> = (0..segments.len()).collect();
    segment_order.sort_by_key(|&index| (segments[index].offset, index));
    fixups.sort_by_key(|f| f.offset);
    let mut previous_end = None;
    for &index in &segment_order {
        let segment = &segments[index];
        if segment.size == 0 {
            continue;
        }
        let segment_end = segment.offset + segment.size;
        if let Some(earlier_end) = previous_end
            && segment.offset < earlier_end
        {
            // __PAGEZERO and __TEXT can intentionally overlap in this
            // image-relative coordinate system. That is harmless when the
            // overlap contains no fixup; a fixup there would have two owners
            // and therefore two incompatible segment ordinals.
            let overlap_end = earlier_end.min(segment_end);
            let first = fixups.partition_point(|fixup| fixup.offset < segment.offset);
            if fixups
                .get(first)
                .is_some_and(|fixup| fixup.offset < overlap_end)
            {
                return Err(invariant(format!(
                    "fixup at {:#x} belongs to overlapping segment spans",
                    fixups[first].offset
                )));
            }
        }
        previous_end = Some(previous_end.map_or(segment_end, |end| end.max(segment_end)));
    }

    // The pointer record has only a small inline addend field (8 unsigned
    // bits for PTR_64, 19 signed bits for an unauthenticated arm64e bind, and
    // none for an authenticated bind). Larger values live in the IMPORT
    // record instead. Since that record's addend applies to every pointer
    // naming it, one symbol used at +300 and -8 needs two import records.
    // Keying only by symbol silently truncated both pointer fields.
    let mut import_records: Vec<(ImportId, i64)> = Vec::new();
    let mut import_record_index: FxHashMap<(ImportId, i64), ImportRecordId> = FxHashMap::default();
    // Parallel only to bind fixups, in the now-sorted fixup order. This costs
    // four bytes per bind and keeps caller-owned Fixup values in their input
    // identity domain; the old code overwrote them with record ordinals.
    let mut bind_records: Vec<ImportRecordId> = Vec::new();
    for fixup in fixups.iter() {
        let FixupKind::Bind { import, addend } = fixup.kind else {
            continue;
        };
        let original = import;
        let original_index = original.index();
        if imports.get(original_index).is_none() {
            return Err(invariant(format!(
                "chained bind names import {}, but only {} imports exist",
                original.0,
                imports.len()
            )));
        }
        let inline = inline_bind_addend_fits(arm64e, fixup.auth, addend);
        let record_addend = if inline { 0 } else { addend };
        let key = (original, record_addend);
        let record = match import_record_index.entry(key) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let import_limit = if arm64e { 1 << 16 } else { 1 << 24 };
                if import_records.len() >= import_limit {
                    return Err(unsupported(format!(
                        "more than {import_limit} chained imports exceed the pointer format's limit"
                    )));
                }
                let index = u32::try_from(import_records.len())
                    .map_err(|_| unsupported("chained-import count exceeds u32"))?;
                import_records.push(key);
                let record = ImportRecordId::new(index);
                entry.insert(record);
                record
            }
        };
        bind_records.push(record);
    }
    // --- chain the slots, one chain per page, and write them in ------------
    // Walk sorted non-overlapping segments and sorted fixups together. Besides
    // making uncovered fixups explicit, this is one linear pass: the previous
    // implementation rescanned every fixup and allocated an index Vec for
    // every segment.
    let mut seg_pages: Vec<Option<Vec<u16>>> = vec![None; segments.len()];
    let mut fixup_cursor = 0usize;
    let mut bind_cursor = 0usize;
    for &segment_index in &segment_order {
        let seg = &segments[segment_index];
        if seg.size == 0 {
            continue;
        }
        if fixups
            .get(fixup_cursor)
            .is_some_and(|fixup| fixup.offset < seg.offset)
        {
            return Err(invariant(format!(
                "chained fixup at {:#x} lies outside every segment span",
                fixups[fixup_cursor].offset
            )));
        }
        let n_pages = usize::from(
            u16::try_from(seg.size.div_ceil(page_size))
                .map_err(|_| unsupported("chained-fixup page count exceeds u16"))?,
        );
        let mut starts = vec![DYLD_CHAINED_PTR_START_NONE; n_pages];
        let mut any = false;
        let seg_end = seg.offset + seg.size;
        let segment_start = fixup_cursor;
        while fixups
            .get(fixup_cursor)
            .is_some_and(|fixup| fixup.offset < seg_end)
        {
            fixup_cursor += 1;
        }
        let mut i = segment_start;
        while i < fixup_cursor {
            let page = (fixups[i].offset - seg.offset) / page_size;
            // Every fixup on this page, in order.
            let mut j = i;
            while j < fixup_cursor && (fixups[j].offset - seg.offset) / page_size == page {
                j += 1;
            }
            let first = fixups[i].offset - seg.offset - page * page_size;
            let first = u16::try_from(first).map_err(|_| {
                unsupported(format!(
                    "chained-fixup page start {first:#x} exceeds the u16 field"
                ))
            })?;
            if first >= DYLD_CHAINED_PTR_START_MULTI {
                return Err(unsupported(format!(
                    "chained-fixup page start {first:#x} collides with dyld's reserved values"
                )));
            }
            let page_index = usize::from(u16::try_from(page).map_err(|_| {
                unsupported(format!("chained-fixup page index {page} exceeds u16"))
            })?);
            starts[page_index] = first;
            any = true;
            for k in i..j {
                // `next` is the stride to the following fixup ON THIS PAGE; the
                // last one in a page terminates the chain with 0.
                // The stride UNIT differs by format: 4 bytes for the plain
                // 64-bit chains, 8 for arm64e. Encoding an 8-byte gap as 2
                // strides when the reader multiplies by 8 sends it 16 bytes
                // on — so the chain walks past the next fixup and reads
                // whatever follows as a pointer record.
                let stride = if arm64e { 8 } else { 4 };
                let next = if k + 1 < j {
                    let delta = fixups[k + 1].offset - fixups[k].offset;
                    if delta == 0 || !delta.is_multiple_of(stride) {
                        return Err(invariant(format!(
                            "chained fixups at {:#x} and {:#x} are not separated by a nonzero \
                             {stride}-byte stride",
                            fixups[k].offset,
                            fixups[k + 1].offset,
                        )));
                    }
                    delta / stride
                } else {
                    0
                };
                // `next` is 12 bits. It cannot overflow for the page sizes we
                // emit (a 16 KiB page holds a maximum stride of 4095), but
                // `pack` shifts it into place with no mask, so an overflow
                // would silently corrupt the bind bit and the target rather
                // than fail — the kind of thing that only shows up as a
                // crash in someone's program.
                // arm64e spends a bit of `next` on the auth flag, so its
                // reach is half as far.
                let limit = if arm64e { 0x7FF } else { 0xFFF };
                if next > limit {
                    return Err(unsupported(format!(
                        "chained-fixup stride {next} exceeds the `next` field \
                         (page size {page_size:#x}, limit {limit:#x})"
                    )));
                }
                let f = &fixups[k];
                let prepared = match f.kind {
                    FixupKind::Rebase { target } => PreparedFixupKind::Rebase { target },
                    FixupKind::Bind { addend, .. } => {
                        let record = *bind_records
                            .get(bind_cursor)
                            .ok_or_else(|| invariant("missing prepared chained-import record"))?;
                        bind_cursor += 1;
                        PreparedFixupKind::Bind {
                            record,
                            addend: if inline_bind_addend_fits(arm64e, f.auth, addend) {
                                addend
                            } else {
                                0
                            },
                        }
                    }
                };
                let v = if arm64e {
                    pack_arm64e(prepared, f.auth, next)
                } else {
                    pack(prepared, next)
                };
                let at = usize::try_from(f.offset).map_err(|_| {
                    invariant(format!("fixup offset {:#x} does not fit usize", f.offset))
                })?;
                // A fixup site outside the image means the layout and the
                // relocation set disagree — refuse rather than panic.
                let Some(end) = at.checked_add(8).filter(|&end| end <= image.len()) else {
                    return Err(invariant(format!(
                        "fixup at {at:#x} lies outside the image"
                    )));
                };
                image[at..end].copy_from_slice(&v.to_le_bytes());
            }
            i = j;
        }
        seg_pages[segment_index] = any.then_some(starts);
    }
    if fixup_cursor != fixups.len() {
        return Err(invariant(format!(
            "{} of {} chained fixups lie outside every segment span and would never \
             be applied",
            fixups.len() - fixup_cursor,
            fixups.len()
        )));
    }
    if bind_cursor != bind_records.len() {
        return Err(invariant("unused prepared chained-import records"));
    }

    // --- imports table and its strings -------------------------------------
    let symbol_bytes = imports.iter().try_fold(1usize, |size, imp| {
        size.checked_add(imp.name.len())
            .and_then(|size| size.checked_add(1))
            .ok_or_else(|| unsupported("chained-import symbol strings overflow usize"))
    })?;
    u32::try_from(symbol_bytes)
        .map_err(|_| unsupported("chained-import symbol strings exceed 4 GiB"))?;
    let mut symbols = Vec::with_capacity(symbol_bytes);
    symbols.push(0); // index 0 is the empty string
    let mut name_offsets: Vec<u32> = Vec::with_capacity(imports.len());
    for imp in imports {
        let name_off = u32::try_from(symbols.len())
            .map_err(|_| unsupported("chained-import symbol strings exceed 4 GiB"))?;
        name_offsets.push(name_off);
        symbols.extend_from_slice(&imp.name);
        symbols.push(0);
    }
    let has_record_addends = import_records.iter().any(|&(_, addend)| addend != 0);
    let compact_fields_fit = import_records.iter().all(|&(original, addend)| {
        let original = original.index();
        let imp = &imports[original];
        (-15..=240).contains(&imp.lib_ordinal.raw())
            && name_offsets[original] <= 0x7f_ffff
            && i32::try_from(addend).is_ok()
    });
    let imports_format = if !compact_fields_fit {
        DYLD_CHAINED_IMPORT_ADDEND64
    } else if has_record_addends {
        DYLD_CHAINED_IMPORT_ADDEND
    } else {
        DYLD_CHAINED_IMPORT
    };

    let mut import_recs: Vec<u8> = Vec::new();
    for &(original, addend) in &import_records {
        let original = original.index();
        let imp = &imports[original];
        let name_off = name_offsets[original];
        match imports_format {
            DYLD_CHAINED_IMPORT => {
                let ord = u32::from(ordinal8_bits(imp.lib_ordinal));
                let packed = ord | ((imp.weak as u32) << 8) | (name_off << 9);
                import_recs.extend_from_slice(&packed.to_le_bytes());
            }
            DYLD_CHAINED_IMPORT_ADDEND => {
                let ord = u32::from(ordinal8_bits(imp.lib_ordinal));
                let packed = ord | ((imp.weak as u32) << 8) | (name_off << 9);
                import_recs.extend_from_slice(&packed.to_le_bytes());
                let addend = i32::try_from(addend).map_err(|_| {
                    invariant(format!("chained import addend {addend} exceeds i32"))
                })?;
                import_recs.extend_from_slice(&addend.to_le_bytes());
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                if !(-15..=65_520).contains(&imp.lib_ordinal.raw()) {
                    return Err(unsupported(format!(
                        "dylib ordinal {} does not fit a chained import",
                        imp.lib_ordinal.raw()
                    )));
                }
                let ord = u64::from(ordinal16_bits(imp.lib_ordinal));
                let packed = ord | ((imp.weak as u64) << 16) | ((name_off as u64) << 32);
                import_recs.extend_from_slice(&packed.to_le_bytes());
                import_recs.extend_from_slice(&addend.cast_unsigned().to_le_bytes());
            }
            _ => unreachable!(),
        }
    }

    // --- assemble ----------------------------------------------------------
    // `dyld_chained_starts_in_segment` begins with a u64 (`segment_offset`),
    // so both the starts blob and the seg-info table inside it are 8-byte
    // aligned. ld64 pads the 28-byte header to 32 and the seg_info_offset
    // table from 20 to 24 for a four-segment image; matching it is what makes
    // the offsets below land where dyld and `dyld_info` expect.
    const HEADER: usize = 28; // 7 x u32
    let starts_off = HEADER.next_multiple_of(8);
    let mut starts_blob: Vec<u8> = Vec::new();
    let segment_count = u32::try_from(segments.len())
        .map_err(|_| unsupported("chained-fixup segment count exceeds u32"))?;
    starts_blob.extend_from_slice(&segment_count.to_le_bytes());
    let seg_off_table = 4usize
        .checked_add(
            4usize
                .checked_mul(segments.len())
                .ok_or_else(|| unsupported("chained segment-offset table overflows usize"))?,
        )
        .and_then(|size| size.checked_add(7))
        .map(|size| size & !7)
        .ok_or_else(|| unsupported("chained segment-offset table overflows usize"))?;
    let mut seg_infos: Vec<u8> = Vec::new();
    let mut seg_offsets: Vec<u32> = Vec::new();
    for (si, pages) in seg_pages.iter().enumerate() {
        match pages {
            None => seg_offsets.push(0),
            Some(starts) => {
                let seg_offset = seg_off_table
                    .checked_add(seg_infos.len())
                    .ok_or_else(|| unsupported("chained segment-info offset overflows usize"))?;
                seg_offsets.push(u32::try_from(seg_offset).map_err(|_| {
                    unsupported("chained segment-info offset exceeds the u32 field")
                })?);
                let page_count = u16::try_from(starts.len())
                    .map_err(|_| unsupported("chained-fixup page count exceeds u16"))?;
                let size =
                    22usize
                        .checked_add(2usize.checked_mul(starts.len()).ok_or_else(|| {
                            unsupported("chained segment-info size overflows usize")
                        })?)
                        .ok_or_else(|| unsupported("chained segment-info size overflows usize"))?;
                let encoded_size = u32::try_from(size)
                    .map_err(|_| unsupported("chained segment-info size exceeds u32"))?;
                seg_infos.extend_from_slice(&encoded_size.to_le_bytes());
                seg_infos.extend_from_slice(&encoded_page_size.to_le_bytes());
                seg_infos.extend_from_slice(
                    &if arm64e {
                        DYLD_CHAINED_PTR_ARM64E_USERLAND
                    } else {
                        DYLD_CHAINED_PTR_64_OFFSET
                    }
                    .to_le_bytes(),
                );
                seg_infos.extend_from_slice(&segments[si].offset.to_le_bytes());
                seg_infos.extend_from_slice(&0u32.to_le_bytes()); // max_valid_pointer
                seg_infos.extend_from_slice(&page_count.to_le_bytes());
                for s in starts {
                    seg_infos.extend_from_slice(&s.to_le_bytes());
                }
            }
        }
    }
    for o in &seg_offsets {
        starts_blob.extend_from_slice(&o.to_le_bytes());
    }
    while starts_blob.len() < seg_off_table {
        starts_blob.push(0);
    }
    starts_blob.extend_from_slice(&seg_infos);
    while !starts_blob.len().is_multiple_of(8) {
        starts_blob.push(0);
    }

    let imports_off = starts_off
        .checked_add(starts_blob.len())
        .ok_or_else(|| unsupported("chained imports offset overflows usize"))?;
    let symbols_off = imports_off
        .checked_add(import_recs.len())
        .ok_or_else(|| unsupported("chained symbols offset overflows usize"))?;
    let encoded_starts_off =
        u32::try_from(starts_off).map_err(|_| unsupported("chained starts offset exceeds u32"))?;
    let encoded_imports_off = u32::try_from(imports_off)
        .map_err(|_| unsupported("chained imports offset exceeds u32"))?;
    let encoded_symbols_off = u32::try_from(symbols_off)
        .map_err(|_| unsupported("chained symbols offset exceeds u32"))?;
    let import_count = u32::try_from(import_records.len())
        .map_err(|_| unsupported("chained import count exceeds u32"))?;

    let capacity = symbols_off
        .checked_add(symbols.len())
        .and_then(|size| size.checked_add(8))
        .ok_or_else(|| unsupported("chained-fixup blob size overflows usize"))?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&0u32.to_le_bytes()); // fixups_version
    out.extend_from_slice(&encoded_starts_off.to_le_bytes());
    out.extend_from_slice(&encoded_imports_off.to_le_bytes());
    out.extend_from_slice(&encoded_symbols_off.to_le_bytes());
    out.extend_from_slice(&import_count.to_le_bytes());
    out.extend_from_slice(&imports_format.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // symbols_format: uncompressed
    while out.len() < starts_off {
        out.push(0);
    }
    out.extend_from_slice(&starts_blob);
    out.extend_from_slice(&import_recs);
    out.extend_from_slice(&symbols);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(b: &[u8]) -> (u32, u32, u32, u32, u32, u32, u32) {
        let g = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        (g(0), g(1), g(2), g(3), g(4), g(5), g(6))
    }

    /// The shape ld64 produces for a hello-world: one bind in __DATA_CONST,
    /// one import, `pointer_format=6`, `page_size=0x4000`.
    #[test]
    fn matches_ld64_shape_for_a_single_bind() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![
            SegmentSpan {
                offset: 0,
                size: 0x4000,
            }, // __TEXT, no fixups
            SegmentSpan {
                offset: 0x4000,
                size: 0x4000,
            }, // __DATA_CONST
        ];
        let mut fx = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend: 0,
            },
            auth: None,
        }];
        let imports = vec![Import {
            name: b"_printf".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();

        let (ver, starts, imps, syms, count, ifmt, sfmt) = hdr(&blob);
        assert_eq!((ver, count, ifmt, sfmt), (0, 1, DYLD_CHAINED_IMPORT, 0));
        // 28-byte header padded to 8 for the u64 inside starts_in_segment.
        assert_eq!(starts, 32);

        // starts_in_image: 2 segments, first has no fixups. Read everything
        // through `starts` — hardcoding 28 here is what broke when the header
        // gained its 8-byte alignment padding.
        let sb = starts as usize;
        let seg_count = u32::from_le_bytes(blob[sb..sb + 4].try_into().unwrap());
        assert_eq!(seg_count, 2);
        let o0 = u32::from_le_bytes(blob[sb + 4..sb + 8].try_into().unwrap());
        let o1 = u32::from_le_bytes(blob[sb + 8..sb + 12].try_into().unwrap());
        assert_eq!(
            o0, 0,
            "a segment with no fixups must have seg_info_offset 0"
        );
        let p = starts as usize + o1 as usize;
        let page_size = u16::from_le_bytes(blob[p + 4..p + 6].try_into().unwrap());
        let ptr_fmt = u16::from_le_bytes(blob[p + 6..p + 8].try_into().unwrap());
        let seg_off = u64::from_le_bytes(blob[p + 8..p + 16].try_into().unwrap());
        let pages = u16::from_le_bytes(blob[p + 20..p + 22].try_into().unwrap());
        let first = u16::from_le_bytes(blob[p + 22..p + 24].try_into().unwrap());
        assert_eq!(
            (page_size, ptr_fmt, seg_off, pages, first),
            (0x4000, 6, 0x4000, 1, 0)
        );

        // the import record and its name
        let rec = u32::from_le_bytes(blob[imps as usize..imps as usize + 4].try_into().unwrap());
        assert_eq!(rec & 0xff, 1, "lib_ordinal");
        assert_eq!((rec >> 8) & 1, 0, "weak");
        let noff = (rec >> 9) as usize;
        let s = &blob[syms as usize + noff..];
        assert_eq!(&s[..7], b"_printf");

        // and the slot itself: ld64 writes exactly 0x8000000000000000 here
        let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
        assert_eq!(slot, 0x8000_0000_0000_0000);
    }

    /// Several fixups on one page must form a chain: each `next` is the stride
    /// in 4-byte units to the following one, and the last terminates with 0.
    #[test]
    fn chains_within_a_page_and_terminates() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let mut fx = vec![
            Fixup {
                offset: 0x4000,
                kind: FixupKind::Rebase { target: 0x1234 },
                auth: None,
            },
            Fixup {
                offset: 0x4008,
                kind: FixupKind::Rebase { target: 0x5678 },
                auth: None,
            },
            Fixup {
                offset: 0x4020,
                kind: FixupKind::Bind {
                    import: ImportId::new(0),
                    addend: 16,
                },
                auth: None,
            },
        ];
        let imports = vec![Import {
            name: b"_x".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
        let at = |o: usize| u64::from_le_bytes(image[o..o + 8].try_into().unwrap());
        let next = |v: u64| (v >> 51) & 0xfff;
        assert_eq!(
            next(at(0x4000)),
            2,
            "0x4000 -> 0x4008 is 8 bytes = 2 strides"
        );
        assert_eq!(
            next(at(0x4008)),
            6,
            "0x4008 -> 0x4020 is 24 bytes = 6 strides"
        );
        assert_eq!(next(at(0x4020)), 0, "last on the page terminates");
        assert_eq!(at(0x4000) & 0xF_FFFF_FFFF, 0x1234);
        assert_eq!(at(0x4000) >> 63, 0, "rebase");
        assert_eq!(at(0x4020) >> 63, 1, "bind");
        assert_eq!(at(0x4020) & 0xFF_FFFF, 0, "import ordinal");
        assert_eq!(
            (at(0x4020) >> 24) & 0xFF,
            16,
            "addend rides in the packed record"
        );
    }

    /// A page with no fixups is DYLD_CHAINED_PTR_START_NONE, and chains never
    /// span pages — the last fixup on a page terminates even when another
    /// follows on the next one.
    #[test]
    fn pages_are_independent() {
        let mut image = vec![0u8; 0x10000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0xC000,
        }]; // 3 pages
        let mut fx = vec![
            Fixup {
                offset: 0x4000,
                kind: FixupKind::Rebase { target: 1 },
                auth: None,
            },
            // nothing on page 1 (0x8000..0xC000)
            Fixup {
                offset: 0xC000,
                kind: FixupKind::Rebase { target: 2 },
                auth: None,
            },
        ];
        let blob = build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();
        let starts_off = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
        let o =
            u32::from_le_bytes(blob[starts_off + 4..starts_off + 8].try_into().unwrap()) as usize;
        let p = starts_off + o;
        let pages = u16::from_le_bytes(blob[p + 20..p + 22].try_into().unwrap());
        assert_eq!(pages, 3);
        let s =
            |i: usize| u16::from_le_bytes(blob[p + 22 + 2 * i..p + 24 + 2 * i].try_into().unwrap());
        assert_eq!(s(0), 0);
        assert_eq!(s(1), DYLD_CHAINED_PTR_START_NONE, "empty page");
        assert_eq!(s(2), 0);
        let at = |o: usize| u64::from_le_bytes(image[o..o + 8].try_into().unwrap());
        assert_eq!((at(0x4000) >> 51) & 0xfff, 0, "chain must not cross a page");
    }

    /// An addend outside 0..=255 forces the wider import format.
    #[test]
    fn large_addend_selects_the_wide_import_format() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let mut fx = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend: 4096,
            },
            auth: None,
        }];
        let imports = vec![Import {
            name: b"_x".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
        let (_, _, imports_off, _, count, format, _) = hdr(&blob);
        assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND));
        let record_addend = i32::from_le_bytes(
            blob[imports_off as usize + 4..imports_off as usize + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(record_addend, 4096, "wide import lost its addend");
        let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
        assert_eq!((slot >> 24) & 0xff, 0, "wide addend also remained inline");
    }

    /// One symbol used with incompatible out-of-line addends needs distinct
    /// import records; the inline +24 use can keep sharing the zero-addend one.
    #[test]
    fn multiple_addends_for_one_symbol_get_distinct_import_records() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let mut fx: Vec<Fixup> = [0, 24, 300, -8]
            .into_iter()
            .enumerate()
            .map(|(index, addend)| Fixup {
                offset: 0x4000 + (index * 8) as u64,
                kind: FixupKind::Bind {
                    import: ImportId::new(0),
                    addend,
                },
                auth: None,
            })
            .collect();
        let imports = vec![Import {
            name: b"_target".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
        assert_eq!(
            fx.iter()
                .map(|fixup| fixup.kind.clone())
                .collect::<Vec<_>>(),
            [0, 24, 300, -8]
                .map(|addend| FixupKind::Bind {
                    import: ImportId::new(0),
                    addend,
                })
                .to_vec(),
            "building must not replace input import ids with record ordinals",
        );
        let (_, _, imports_off, _, count, format, _) = hdr(&blob);
        assert_eq!((count, format), (3, DYLD_CHAINED_IMPORT_ADDEND));

        let record_addend = |index: usize| {
            let start = imports_off as usize + index * 8 + 4;
            i32::from_le_bytes(blob[start..start + 4].try_into().unwrap())
        };
        assert_eq!(
            [record_addend(0), record_addend(1), record_addend(2)],
            [0, 300, -8]
        );

        let slot = |index: usize| {
            let start = 0x4000 + index * 8;
            u64::from_le_bytes(image[start..start + 8].try_into().unwrap())
        };
        let ordinal = |value: u64| value & 0xff_ffff;
        let addend = |value: u64| (value >> 24) & 0xff;
        assert_eq!(
            [
                ordinal(slot(0)),
                ordinal(slot(1)),
                ordinal(slot(2)),
                ordinal(slot(3))
            ],
            [0, 0, 1, 2]
        );
        assert_eq!(
            [
                addend(slot(0)),
                addend(slot(1)),
                addend(slot(2)),
                addend(slot(3))
            ],
            [0, 24, 0, 0]
        );
    }

    #[test]
    fn addend_beyond_i32_uses_the_64_bit_import_format() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let addend = i64::from(i32::MAX) + 1;
        let mut fixups = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend,
            },
            auth: None,
        }];
        let imports = vec![Import {
            name: b"_target".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        let blob = build(&mut image, &segs, &mut fixups, &imports, 0x4000, false).unwrap();
        let (_, _, imports_off, _, count, format, _) = hdr(&blob);
        assert_eq!((count, format), (1, DYLD_CHAINED_IMPORT_ADDEND64));
        let stored = u64::from_le_bytes(
            blob[imports_off as usize + 8..imports_off as usize + 16]
                .try_into()
                .unwrap(),
        );
        assert_eq!(stored, addend.cast_unsigned());
    }

    /// The exact offsets `ld64` produced for a hello-world: a four-segment
    /// image with one bind and one import. Decoded from a real binary with
    /// `dyld_info`, so this is a compatibility assertion, not a restatement of
    /// the encoder.
    #[test]
    fn reproduces_ld64_offsets_for_hello_world() {
        let mut image = vec![0u8; 0x8000];
        let segs = vec![
            SegmentSpan {
                offset: 0,
                size: 0x4000,
            }, // __PAGEZERO (no fixups)
            SegmentSpan {
                offset: 0,
                size: 0x4000,
            }, // __TEXT     (no fixups)
            SegmentSpan {
                offset: 0x4000,
                size: 0x4000,
            }, // __DATA_CONST
            SegmentSpan {
                offset: 0x8000,
                size: 0x4000,
            }, // __LINKEDIT (no fixups)
        ];
        let mut fx = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Bind {
                import: ImportId::new(0),
                addend: 0,
            },
            auth: None,
        }];
        let imports = vec![Import {
            name: b"_printf".to_vec(),
            lib_ordinal: DylibOrdinal::from_raw(1),
            weak: false,
        }];
        let blob = build(&mut image, &segs, &mut fx, &imports, 0x4000, false).unwrap();
        let (_, starts, imps, syms, ..) = hdr(&blob);
        assert_eq!(
            (starts, imps, syms),
            (32, 80, 84),
            "must match ld64 byte for byte"
        );
        assert_eq!(blob.len(), 96, "ld64 emits a 96-byte blob for this image");
        // seg_info_offset table: only __DATA_CONST has fixups, at rel 24.
        let o = |i: usize| {
            u32::from_le_bytes(
                blob[starts as usize + 4 + 4 * i..starts as usize + 8 + 4 * i]
                    .try_into()
                    .unwrap(),
            )
        };
        assert_eq!([o(0), o(1), o(2), o(3)], [0, 0, 24, 0]);
    }

    /// A rebase target's TOP BYTE survives into `high8` rather than being
    /// masked off with the rest of the word.
    ///
    /// The encoders are pure functions, so this holds on any host — worth
    /// stating because the bug that motivated it (a target masked to its low
    /// 36 bits, dropping the tag) was caught only by an integration test that
    /// runs the image, and so skipped everywhere except a macOS arm64 host.
    /// libc++ puts a tag there: `type_info::__type_name` carries its top bit
    /// set when the name is non-unique, and losing it silently changes
    /// `typeid(a) == typeid(b)` from a string compare to a pointer compare.
    #[test]
    fn rebase_keeps_the_tag_in_the_high_byte() {
        // Top bit set, exactly as libc++ marks a non-unique type_info name.
        const TAGGED: u64 = 0x8000_0000_0000_1234;
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let mut fx = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Rebase { target: TAGGED },
            auth: None,
        }];
        build(&mut image, &segs, &mut fx, &[], 0x4000, false).unwrap();

        let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
        assert_eq!(
            slot & 0xF_FFFF_FFFF,
            0x1234,
            "the low 36 bits are the target"
        );
        assert_eq!(
            (slot >> 36) & 0xFF,
            0x80,
            "high8 (bits 36..44) lost the tag: the target was masked to 36 bits",
        );
        assert_eq!(slot >> 63, 0, "still a rebase");
    }

    /// The same property for arm64e, whose rebase keeps 43 low bits and puts
    /// `high8` at bit 43 — a separate code path that had the same masking.
    #[test]
    fn arm64e_rebase_keeps_the_tag_in_the_high_byte() {
        const TAGGED: u64 = 0x8000_0000_0000_1234;
        let mut image = vec![0u8; 0x8000];
        let segs = vec![SegmentSpan {
            offset: 0x4000,
            size: 0x4000,
        }];
        let mut fx = vec![Fixup {
            offset: 0x4000,
            kind: FixupKind::Rebase { target: TAGGED },
            auth: None,
        }];
        build(&mut image, &segs, &mut fx, &[], 0x4000, true).unwrap();

        let slot = u64::from_le_bytes(image[0x4000..0x4008].try_into().unwrap());
        assert_eq!(
            slot & 0x7FF_FFFF_FFFF,
            0x1234,
            "the low 43 bits are the target"
        );
        assert_eq!(
            (slot >> 43) & 0xFF,
            0x80,
            "high8 (bits 43..51) lost the tag: the target was masked to 43 bits",
        );
        assert_eq!(slot >> 63, 0, "unauthenticated");
        assert_eq!((slot >> 62) & 1, 0, "still a rebase");
    }

    fn one_rebase(offset: u64) -> Vec<Fixup> {
        vec![Fixup {
            offset,
            kind: FixupKind::Rebase { target: 1 },
            auth: None,
        }]
    }

    #[test]
    fn rejects_zero_or_unencodable_page_sizes() {
        let mut image = vec![0u8; 8];
        let segments = [SegmentSpan { offset: 0, size: 8 }];

        let error = build(&mut image, &segments, &mut one_rebase(0), &[], 0, false).unwrap_err();
        assert!(error.message().contains("nonzero"), "{error}");

        let error = build(
            &mut image,
            &segments,
            &mut one_rebase(0),
            &[],
            u64::from(u16::MAX) + 1,
            false,
        )
        .unwrap_err();
        assert!(error.message().contains("exceeds u16"), "{error}");
    }

    #[test]
    fn rejects_page_counts_that_do_not_fit_the_format() {
        let mut image = vec![];
        let segments = [SegmentSpan {
            offset: 0,
            size: u64::from(u16::MAX) + 1,
        }];
        let error = build(&mut image, &segments, &mut [], &[], 1, false).unwrap_err();
        assert!(error.message().contains("exceeding u16"), "{error}");
    }

    #[test]
    fn rejects_reserved_page_start_values() {
        let mut image = vec![0u8; 0x9000];
        let segments = [SegmentSpan {
            offset: 0,
            size: 0x9000,
        }];
        let error = build(
            &mut image,
            &segments,
            &mut one_rebase(0x8000),
            &[],
            0x9000,
            false,
        )
        .unwrap_err();
        assert!(error.message().contains("reserved values"), "{error}");
    }

    #[test]
    fn rejects_duplicate_or_misaligned_chain_steps() {
        let mut image = vec![0u8; 0x100];
        let segments = [SegmentSpan {
            offset: 0,
            size: 0x100,
        }];
        let mut duplicate = [one_rebase(0).remove(0), one_rebase(0).remove(0)];
        let error = build(&mut image, &segments, &mut duplicate, &[], 0x100, false).unwrap_err();
        assert!(error.message().contains("nonzero 4-byte stride"), "{error}");

        let mut misaligned = [one_rebase(0).remove(0), one_rebase(6).remove(0)];
        let error = build(&mut image, &segments, &mut misaligned, &[], 0x100, false).unwrap_err();
        assert!(error.message().contains("nonzero 4-byte stride"), "{error}");
    }

    #[test]
    fn rejects_fixups_covered_by_overlapping_spans() {
        let mut image = vec![0u8; 8];
        let segments = [
            SegmentSpan { offset: 0, size: 8 },
            SegmentSpan { offset: 0, size: 8 },
        ];
        let error = build(
            &mut image,
            &segments,
            &mut one_rebase(0),
            &[],
            0x1000,
            false,
        )
        .unwrap_err();
        assert!(
            error.message().contains("overlapping segment spans"),
            "{error}"
        );
    }

    #[test]
    fn signed_ordinals_keep_their_twos_complement_bits() {
        assert_eq!(ordinal8_bits(DylibOrdinal::from_raw(-1)), 0xff);
        assert_eq!(ordinal8_bits(DylibOrdinal::from_raw(-15)), 0xf1);
        assert_eq!(ordinal16_bits(DylibOrdinal::from_raw(-1)), 0xffff);
        assert_eq!(ordinal16_bits(DylibOrdinal::from_raw(-15)), 0xfff1);
    }
}
