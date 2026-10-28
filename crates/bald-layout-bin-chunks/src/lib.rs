pub mod lookup;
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
    /// `rel` is u32: one file's sections of one output name summing past
    /// 4GiB is rejected at pack time.
    Normal {
        chunk: ChunkId,
        rel: u32,
    },
}

/// A `SecClass` in the 8 bytes its per-section tables store: the tag and
/// the chunk share one word, so a chunk index is limited to `u32::MAX - 5`.
/// All-zero bytes are `Dropped`, so a fresh zeroed table already drops every
/// section and only the sections a file keeps touch memory.
#[derive(Clone, Copy, bytemuck::Zeroable)]
#[repr(C)]
pub struct PackedClass {
    code: u32,
    rel: u32,
}

impl PackedClass {
    const NORMAL: u32 = 5;
    /// Chunk indices this encoding can hold.
    pub const MAX_CHUNKS: usize = (u32::MAX - Self::NORMAL) as usize;

    #[inline]
    pub fn new(class: SecClass) -> Self {
        let (code, rel) = match class {
            SecClass::Dropped => (0, 0),
            SecClass::Merge => (1, 0),
            SecClass::EhFrame => (2, 0),
            SecClass::Property => (3, 0),
            SecClass::RiscvAttrs => (4, 0),
            SecClass::Normal { chunk, rel } => {
                debug_assert!((chunk.get() as usize) < Self::MAX_CHUNKS);
                (chunk.get() + Self::NORMAL, rel)
            }
        };
        Self { code, rel }
    }

    #[inline]
    pub fn get(self) -> SecClass {
        match self.code {
            0 => SecClass::Dropped,
            1 => SecClass::Merge,
            2 => SecClass::EhFrame,
            3 => SecClass::Property,
            4 => SecClass::RiscvAttrs,
            code => SecClass::Normal {
                chunk: ChunkId::from_u32(code - Self::NORMAL),
                rel: self.rel,
            },
        }
    }
}

const _: [(); 8] = [(); std::mem::size_of::<PackedClass>()];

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
    /// OR of allocation, write, execution and TLS flags over all contributors.
    pub wx: u64,
    pub sh_type: u32,
    pub size: u64,
    pub align: u64,
}

impl Chunk<'_> {
    /// Pointer cache identity distinguishes NOTE records from ordinary bytes.
    pub fn name_type_key(&self, lld: bool) -> (usize, usize) {
        let class = if lld {
            u8::from(self.sh_type == bald_elf_types::SHT_NOTE)
        } else {
            bald_layout_section_init::compatibility(self.first_flags, self.sh_type)
        };
        (
            self.name.as_ptr() as usize,
            (self.name.len() << 4) | usize::from(class),
        )
    }
}

/// Files contribute to a handful of output names, so an inline array covers
/// virtually every object without a heap Vec per file; the rare exotic file
/// spills to a Vec. The inline slots are `MaybeUninit` so constructing and
/// moving a `FileBin` does not initialize or copy all of them.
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
