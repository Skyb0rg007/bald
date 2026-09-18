use bald_layout_bin_script::ContribRank;
use bald_parallel_write::{assume_init_prefix, assume_init_prefix_mut};

bald_id::define_u32_id! {
    /// Index of one file-local output-name chunk.
    pub struct ChunkId;
}

/// Per-section binning verdict from the parallel classification pass.
#[derive(Clone, Copy)]
pub enum SecClass {
    Dropped,
    Merge,
    EhFrame,
    Property,
    /// `.riscv.attributes`: consumed into one synthetic merged section.
    RiscvAttrs,
    /// Placed in the file-local chunk `chunk` at `rel` bytes past its base.
    /// `rel` is u32 — one FILE's sections of one output name summing past
    /// 4GiB is rejected at pack time with a clear error — which keeps the
    /// per-section entry at 8 bytes instead of 16 (~300k sections on a
    /// mold-scale link; every fresh table page is a fault on the
    /// THP-less machines this linker targets).
    Normal {
        chunk: ChunkId,
        rel: u32,
    },
}

/// One file's contribution to one output section: every same-named placed
/// section of the file, laid out relative to a base the serial fold aligns
/// to `align` (the members' max, so member-level `align_up`s stay exact).
#[derive(Clone, Copy)]
pub struct Chunk<'link> {
    pub name: &'link [u8],
    /// The script input spec that claimed these sections; `ORPHAN` when
    /// no script did. Chunks split on it so one output section's
    /// contributions can be replayed in the script's order.
    pub rank: ContribRank,
    /// sh_flags of the file's first contributor (creation flags for get_sec).
    pub first_flags: u64,
    /// OR of SHF_WRITE|SHF_EXECINSTR over all contributors.
    pub wx: u64,
    pub sh_type: u32,
    pub size: u64,
    pub align: u64,
}

/// Fixed-capacity chunk list: files contribute to a handful of output names,
/// so an inline array covers virtually every object without a heap Vec per
/// file; the occasional exotic file spills to a Vec.
/// The inline slots are `MaybeUninit`: only `..n` is ever read, and stamping
/// an EMPTY template into all 8 slots (~450 bytes) at construction — plus
/// copying it again when the parent `FileBin` moves into the arena — showed
/// up as a per-file memcpy on the profile.
#[expect(
    clippy::large_enum_variant,
    reason = "inline storage avoids a measured heap allocation and copy for nearly every input file"
)]
pub enum Chunks<'link> {
    Inline([std::mem::MaybeUninit<Chunk<'link>>; Chunks::INLINE], usize),
    Spilled(Vec<Chunk<'link>>),
}

impl<'link> Default for Chunks<'link> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'link> Chunks<'link> {
    const INLINE: usize = 8;

    pub fn new() -> Self {
        Chunks::Inline([const { std::mem::MaybeUninit::uninit() }; Self::INLINE], 0)
    }

    pub fn as_slice(&self) -> &[Chunk<'link>] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe { assume_init_prefix(arr, *n) },
            Chunks::Spilled(v) => v,
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [Chunk<'link>] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe { assume_init_prefix_mut(arr, *n) },
            Chunks::Spilled(v) => v,
        }
    }

    pub fn push(&mut self, c: Chunk<'link>) -> usize {
        match self {
            Chunks::Inline(arr, n) => {
                if *n < Self::INLINE {
                    arr[*n].write(c);
                    *n += 1;
                    return *n - 1;
                }
                // SAFETY: all `INLINE` slots are initialized (`n` is full).
                let full = unsafe { assume_init_prefix(arr, *n) };
                let mut v = Vec::with_capacity(Self::INLINE * 2);
                v.extend_from_slice(full);
                v.push(c);
                let idx = v.len() - 1;
                *self = Chunks::Spilled(v);
                idx
            }
            Chunks::Spilled(v) => {
                v.push(c);
                v.len() - 1
            }
        }
    }
}
