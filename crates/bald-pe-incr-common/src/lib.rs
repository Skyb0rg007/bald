//! Owned storage for coalesced COMMON bindings, separate from input sections.
#![forbid(unsafe_code)]
pub mod codec;
pub mod storage;
use bald_pe_incr_model::OutputState;
use bald_relink_reason::{Decline, Kind};
use bald_relink_reuse::{Key, Session};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arena {
    pub output: u32,
    pub offset: u64,
    pub capacity: u64,
    pub alignment: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub arena: Arena,
    pub rva: u64,
    pub size: u64,
}
impl Arena {
    /// The output cursor certifies that a cached allocation has already been
    /// reserved. A future or foreign row cannot appropriate unclaimed space.
    pub fn valid(self, output: &OutputState) -> bool {
        self.capacity != 0
            && output.reserve.0 <= output.cursor
            && output.cursor <= output.reserve.1
            && output.reserve.1 <= output.size
            && output.rva != 0
            && self.alignment.is_power_of_two()
            && output.rva.checked_add(self.offset).is_some_and(|rva| {
                rva.is_multiple_of(self.alignment) && rva.checked_add(self.capacity).is_some()
            })
            && self
                .offset
                .checked_add(self.capacity)
                .is_some_and(|end| end <= output.cursor && end <= output.size)
    }
}
/// The caller supplies the independently proved selected size and alignment;
/// storage ownership does not substitute for exact symbol-selection proofs.
/// No output state changes until every bound and alignment calculation passes.
pub fn allocate(
    output_index: u32,
    output: &mut OutputState,
    prior: Option<Arena>,
    size: u64,
    alignment: u64,
) -> Result<Allocation, Decline> {
    if size == 0 || size > u64::from(u32::MAX) || !alignment.is_power_of_two() {
        return Err("invalid coalesced COMMON size or alignment".into());
    }
    if let Some(arena) = prior {
        if arena.output != output_index || !arena.valid(output) {
            return Err("COMMON storage ownership does not describe this output".into());
        }
        let rva = output.rva + arena.offset;
        if size <= arena.capacity && rva.is_multiple_of(alignment) {
            return Ok(Allocation { arena, rva, size });
        }
    }
    if output.rva == 0 || output.cursor < output.reserve.0 || output.cursor > output.reserve.1 {
        return Err("COMMON output has no valid allocation cursor".into());
    }
    let coordinate = output
        .rva
        .checked_add(output.cursor)
        .and_then(|at| at.checked_add(alignment - 1))
        .ok_or("COMMON alignment overflows")?
        & !(alignment - 1);
    let offset = coordinate
        .checked_sub(output.rva)
        .ok_or("COMMON coordinate overflows")?;
    let capacity = size
        .checked_add(size / 2)
        .and_then(|n| n.checked_add(64))
        .ok_or("COMMON capacity overflows")?;
    let remaining = output
        .reserve
        .1
        .min(output.size)
        .checked_sub(offset)
        .ok_or_else(|| Decline::new(Kind::Capacity, "COMMON output reserve is exhausted"))?;
    let capacity = capacity.min(remaining);
    let end = offset
        .checked_add(capacity)
        .ok_or("COMMON allocation overflows")?;
    if capacity < size
        || end > output.reserve.1
        || end > output.size
        || coordinate.checked_add(capacity).is_none()
    {
        return Err(Decline::new(
            Kind::Capacity,
            "COMMON output reserve is exhausted",
        ));
    }
    let arena = Arena {
        output: output_index,
        offset,
        capacity,
        alignment,
    };
    output.cursor = end;
    Ok(Allocation {
        arena,
        rva: coordinate,
        size,
    })
}
pub fn key(generation: [u8; 16], name: u128) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"pe-owned-common-storage-v1");
    key.bytes(&generation);
    key.bytes(&name.to_le_bytes());
    key.finish()
}
pub fn load(session: &Session, generation: [u8; 16], name: u128) -> Option<Arena> {
    codec::decode(&session.retained(key(generation, name))?)
}
/// Cold COMMONs have exactly their selected size; subsequent native growth
/// reserves spare room only for the changed binding. Full links save the same
/// session after all derived records are staged.
pub fn record(
    session: &Session,
    generation: [u8; 16],
    prepared: &bald_pe_write_prepare::Prepared<'_>,
) -> Option<()> {
    let Some(index) = prepared.common_out else {
        return Some(());
    };
    let source = prepared.outsecs.get(index.index())?;
    let index = prepared.canonical(index);
    let output = prepared.outsecs.get(index.index())?;
    if output.rva == 0 || source.rva == 0 {
        return None;
    }
    let base = source.rva.checked_sub(output.rva)?;
    let mut rows = Vec::with_capacity(prepared.common_place.len());
    for (&name, &offset) in &prepared.common_place {
        let at = prepared
            .common_spans
            .binary_search_by_key(&offset, |&(at, _)| at)
            .ok()?;
        let size = prepared.common_spans[at].1;
        let offset = base.checked_add(offset)?;
        let end = offset.checked_add(size)?;
        if size == 0 || end > output.size {
            return None;
        }
        // Preserve the strongest actual alignment of this original address.
        // New selected alignments are independently checked before slot reuse.
        let address = output.rva.checked_add(offset)?;
        let alignment = 1u64.checked_shl(address.trailing_zeros().min(31))?;
        let arena = Arena {
            output: u32::try_from(index.index()).ok()?,
            offset,
            capacity: size,
            alignment,
        };
        // Use the PE name key, rather than a separate hash namespace.
        let name = bald_pe_incr_ordered_state::symbol_key(name);
        rows.push((key(generation, name), codec::encode(arena)?));
    }
    for (key, bytes) in rows {
        session.record_owned(key, bytes);
    }
    Some(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub rva: u64,
    pub output: u32,
    pub size: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub before: Option<Span>,
    pub after: Option<Span>,
}
