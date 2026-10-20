//! Contribution and binding records shared by PE incremental-link proofs.
pub mod keys;
/// Set in a recorded run's output index when the run holds only sections
/// whose place in their output section is their meaning (`fixed_position`).
pub const FIXED_RUN: u32 = 1 << 31;

/// How a name resolves, as the full link resolved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// A definition at `rva`, in output section `out`.
    Defined { rva: u64, out: u32 },
    /// An absolute value.
    Absolute(u64),
    /// An address outside any input section: an import slot or thunk, or a
    /// linker-made table.
    Address(u64),
    /// A name a patch's object stopped defining, which nothing else used:
    /// it no longer resolves.
    Gone,
}

pub struct OutputState {
    pub name: Vec<u8>,
    pub chars: u32,
    pub rva: u64,
    pub file_off: u64,
    pub size: u64,
    /// The tail reserve, as offsets in the section: [start, end).
    pub reserve: (u64, u64),
    /// The next free offset in the reserve.
    pub cursor: u64,
}

/// One placed input section of a hot object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionState {
    /// The section's name and its COMDAT key or ordinal, stable across edits.
    pub key: Vec<u8>,
    /// Initializer/TLS ordering is significant even when `key` is compact.
    pub fixed_position: bool,
    pub out: u32,
    pub off: u64,
    pub len: u64,
    pub capacity: u64,
}

/// An external definition other objects may reference, so it keeps its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    /// Its name's key (`name_key`).
    pub key: u128,
    pub rva: u64,
    /// Whether a moved definition may leave a jump at `rva`, and how many
    /// bytes it has there (0 for data).
    pub thunk_room: u64,
}

pub struct ObjectState {
    pub name: String,
    pub digest: [u8; 16],
    /// Fixed bindings and directives that placement cannot update.
    pub invariants: u64,
    /// Rejected COMDAT definitions whose selection must stay unchanged.
    pub discarded_comdats: u64,
    pub has_directives: bool,
    pub section_flags: bald_pe_incr_refs::policy::SectionFlags,
    /// Only for hot objects: a patch may lay these out again.
    pub detail: Option<ObjectDetail>,
    /// For other objects: where their contributions lie, as runs of
    /// (output section, offset, length) no other object's contribution
    /// interrupts. A patch rebuilds a detail from them (`cold`).
    pub ranges: Vec<(u32, u64, u64)>,
}

pub struct ObjectDetail {
    pub sections: Vec<SectionState>,
    pub pinned: Vec<Pinned>,
    /// The PDB type-merge state of its module (`bald_pdb_incremental`),
    /// empty without a PDB.
    pub pdb_state: Vec<u8>,
}

/// Reserve the common serialized tail from contribution counts, without
/// walking or copying section keys. Unusual long keys can grow it normally.
pub fn tail_hint(objects: &[ObjectState]) -> usize {
    512 + objects
        .iter()
        .map(|object| {
            128 + object.name.len()
                + object.section_flags.as_slice().len() * 8
                + object
                    .detail
                    .as_ref()
                    .map_or(object.ranges.len() * 24, |detail| {
                        detail.sections.len() * 64
                            + detail.pinned.len() * 32
                            + detail.pdb_state.len()
                    })
        })
        .sum::<usize>()
}

/// Resolve an input section's `$` base through the recorded output merges.
pub fn output_named(
    outputs: &[OutputState],
    merges: &[(Vec<u8>, u32)],
    name: &[u8],
) -> Option<u32> {
    let base = name.split(|&b| b == b'$').next().unwrap_or(name);
    if let Some((_, out)) = merges.iter().find(|(merged, _)| merged == base) {
        return Some(*out);
    }
    u32::try_from(outputs.iter().position(|o| o.name == base)?).ok()
}
