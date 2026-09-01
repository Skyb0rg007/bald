use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
#[cfg(windows)]
use bald_input_name::file_identity;
#[cfg(unix)]
use bald_input_name::metadata_identity;
use bald_input_name::{MetadataIdentity, NH_KEY_WORDS, NameHashKeys};
use bald_input_types::{GsymMeta, SectionId, SectionNameLength};
use std::mem::{align_of, size_of};
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
/// The gc precompute's per-file tables, all pure functions of the input
/// file (edges are fi-free, FDEs a flat u32 stream). Cached as one blob
/// per entry; served back as slices into the cache mmap.
#[derive(Clone, Copy)]
pub struct GcPreParts<'link> {
    pub edges: &'link [u64],
    pub offsets: &'link [u32],
    pub referenced: &'link [u64],
    pub rank: &'link [u32],
    pub pinned: &'link [u32],
    pub fdes: &'link [u32],
}

impl<'link> GcPreParts<'link> {
    /// Blob layout: 24B header (nsec, nedges, nrefw, npinned, nfdew, pad —
    /// all u32) then edges u64*, referenced u64*, offsets u32[nsec+1],
    /// rank u32[nrefw+1], pinned u32*, fdes u32*. The u64 arrays come
    /// first so an 8-aligned blob keeps them aligned.
    pub fn decode(blob: &'link [u8], want_nsec: usize, want_nrefw: usize) -> Option<Self> {
        if blob.len() < 24 || !(blob.as_ptr() as usize).is_multiple_of(8) {
            return None;
        }
        let nsec = rd_u32(blob, 0)? as usize;
        let nedges = rd_u32(blob, 4)? as usize;
        let nrefw = rd_u32(blob, 8)? as usize;
        let npinned = rd_u32(blob, 12)? as usize;
        let nfdew = rd_u32(blob, 16)? as usize;
        if nsec != want_nsec || nrefw != want_nrefw {
            return None;
        }
        let mut off = 24usize;
        let mut take = |bytes: usize| -> Option<(usize, usize)> {
            let r = (off, off.checked_add(bytes)?);
            if r.1 > blob.len() {
                return None;
            }
            off = r.1;
            Some(r)
        };
        let e = take(nedges.checked_mul(8)?)?;
        let rf = take(nrefw.checked_mul(8)?)?;
        let o = take(nsec.checked_add(1)?.checked_mul(4)?)?;
        let rk = take(nrefw.checked_add(1)?.checked_mul(4)?)?;
        let pn = take(npinned.checked_mul(4)?)?;
        let fd = take(nfdew.checked_mul(4)?)?;
        Some(GcPreParts {
            edges: bytemuck::cast_slice(&blob[e.0..e.1]),
            referenced: bytemuck::cast_slice(&blob[rf.0..rf.1]),
            offsets: bytemuck::cast_slice(&blob[o.0..o.1]),
            rank: bytemuck::cast_slice(&blob[rk.0..rk.1]),
            pinned: bytemuck::cast_slice(&blob[pn.0..pn.1]),
            fdes: bytemuck::cast_slice(&blob[fd.0..fd.1]),
        })
    }

    pub fn encode_plan(self) -> Option<GcPreEncodePlan<'link>> {
        let section_count = u32::try_from(self.offsets.len().checked_sub(1)?).ok()?;
        let edge_count = u32::try_from(self.edges.len()).ok()?;
        let referenced_count = u32::try_from(self.referenced.len()).ok()?;
        let pinned_count = u32::try_from(self.pinned.len()).ok()?;
        let fde_word_count = u32::try_from(self.fdes.len()).ok()?;
        if self.rank.len() != self.referenced.len().checked_add(1)? {
            return None;
        }
        let encoded_len = [
            self.edges.len().checked_mul(8)?,
            self.referenced.len().checked_mul(8)?,
            self.offsets.len().checked_mul(4)?,
            self.rank.len().checked_mul(4)?,
            self.pinned.len().checked_mul(4)?,
            self.fdes.len().checked_mul(4)?,
        ]
        .into_iter()
        .try_fold(24usize, usize::checked_add)?;
        Some(GcPreEncodePlan {
            parts: self,
            section_count,
            edge_count,
            referenced_count,
            pinned_count,
            fde_word_count,
            encoded_len,
        })
    }
}

/// A validated GC-precompute wire plan. Counts and total size are checked
/// together once; the writer consumes that same proof instead of repeating
/// unchecked casts and assuming a separately calculated buffer length.
#[derive(Clone, Copy)]
pub struct GcPreEncodePlan<'link> {
    parts: GcPreParts<'link>,
    section_count: u32,
    edge_count: u32,
    referenced_count: u32,
    pinned_count: u32,
    fde_word_count: u32,
    encoded_len: usize,
}

impl GcPreEncodePlan<'_> {
    pub fn encoded_len(self) -> usize {
        self.encoded_len
    }

    pub fn encode_into(self, buf: &mut [u8]) -> Option<()> {
        if buf.len() != self.encoded_len {
            return None;
        }
        buf.get_mut(0..4)?
            .copy_from_slice(&self.section_count.to_le_bytes());
        buf.get_mut(4..8)?
            .copy_from_slice(&self.edge_count.to_le_bytes());
        buf.get_mut(8..12)?
            .copy_from_slice(&self.referenced_count.to_le_bytes());
        buf.get_mut(12..16)?
            .copy_from_slice(&self.pinned_count.to_le_bytes());
        buf.get_mut(16..20)?
            .copy_from_slice(&self.fde_word_count.to_le_bytes());
        let mut off = 24usize;
        let mut put = |bytes: &[u8], buf: &mut [u8]| -> Option<()> {
            let end = off.checked_add(bytes.len())?;
            buf.get_mut(off..end)?.copy_from_slice(bytes);
            off = end;
            Some(())
        };
        put(bytemuck::cast_slice(self.parts.edges), buf)?;
        put(bytemuck::cast_slice(self.parts.referenced), buf)?;
        put(bytemuck::cast_slice(self.parts.offsets), buf)?;
        put(bytemuck::cast_slice(self.parts.rank), buf)?;
        put(bytemuck::cast_slice(self.parts.pinned), buf)?;
        put(bytemuck::cast_slice(self.parts.fdes), buf)?;
        (off == self.encoded_len).then_some(())
    }
}

const MAGIC: &[u8; 8] = b"BALDHCB\0";
/// v2 header: [0..8] magic, [8..12] entry len, [12..16] GsymMeta size,
/// [16..24] entry count, [24..32] total file len, [32..40] args hash
/// (0 = null path disabled), [40..48] output size, [48..56] output
/// mtime_ns, [56..64] output ino, [64..72] output dev, [72..80] notes
/// blob offset, [80..88] notes blob len, [88..96] build-id descriptor
/// offset in the output, [96..100] its length, [100..101] its kind,
/// [101..102] incremental mode, [102..103] recent fast-relink hint,
/// [104..112] linker identity (see `exe_identity`), [112..120] command
/// identity with direct input paths replaced by positional markers.
const HEADER_LEN: usize = 120;
const HEADER_ARGS: usize = 32;
const HEADER_OUT_SIZE: usize = 40;
const HEADER_OUT_MTIME: usize = 48;
const HEADER_OUT_INO: usize = 56;
const HEADER_OUT_DEV: usize = 64;
const HEADER_NOTES_OFF: usize = 72;
const HEADER_NOTES_LEN: usize = 80;
const HEADER_BUILD_ID_OFF: usize = 88;
const HEADER_BUILD_ID_LEN: usize = 96;
const HEADER_BUILD_ID_KIND: usize = 100; // 0 = none, 1 = content hash, 2 = explicit
/// Identity of the bald binary that WROTE this cache.
///
/// The per-file tables here are derived by linker code — fragment shard
/// layouts, `GsymMeta` contents, merge-scan blob geometry. A cache written by
/// a different build can be internally consistent and still be misparsed by
/// this one: bumping `NSH` from 8 to 16 changed the merge-scan blob's stride
/// and made an old cache panic the reader (`range start index 31 out of range
/// for slice of length 0`). Every other validator here checks the INPUTS —
/// size, mtime, content probes — and none of them notice that the *linker*
/// changed.
///
/// The documented guarantee ("corruption at worst forces a full relink") held
/// for damaged bytes, which the tests cover, and not for a structurally
/// different but self-consistent file. This closes that: a cache is only
/// served to the binary that wrote it. Bumping MAGIC by hand would fix one
/// instance; this fixes the class, at the cost of one full relink after every
/// linker rebuild — which is the correct behaviour, since the tables are
/// derived from linker code.
const HEADER_EXE_ID: usize = 104;
const HEADER_RENAME_ARGS: usize = 112;
const HEADER_INCREMENTAL: usize = 101; // layout had --incremental slack
const HEADER_RECENT_RELINK: usize = 102; // repeated-warm routing hint
/// The NH key material sits right after the header: the cached confirm
/// hashes are functions of these keys, so a warm run installs them into its
/// link-owned name-hash context before hashing anything.
const KEYS_LEN: usize = NH_KEY_WORDS * 8;
const ENTRY_LEN: usize = 152;
const ENTRIES_OFFSET: usize = HEADER_LEN + KEYS_LEN;

const ENTRY_PATH_OFF: usize = 0;
const ENTRY_PATH_LEN: usize = 8;
const ENTRY_SIZE: usize = 16;
const ENTRY_MTIME: usize = 24;
const ENTRY_NSYMS: usize = 32;
const ENTRY_FIRST_GLOBAL: usize = 36;
const ENTRY_STRTAB_LEN: usize = 40;
const ENTRY_META_OFF: usize = 48;
const ENTRY_SYMTAB_HASH: usize = 56;
const ENTRY_META_COUNT: usize = 64;
const ENTRY_SIG_OFF: usize = 72;
const ENTRY_SIG_COUNT: usize = 80;
const ENTRY_SECLENS_OFF: usize = 88;
const ENTRY_SECLENS_COUNT: usize = 96;
const ENTRY_GCPRE_OFF: usize = 104;
const ENTRY_GCPRE_LEN: usize = 112;
const ENTRY_MERGESCAN_OFF: usize = 120;
const ENTRY_MERGESCAN_LEN: usize = 128;
const ENTRY_PATCH_OFF: usize = 136;
const ENTRY_PATCH_LEN: usize = 144;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheOutputIdentity {
    pub size: u64,
    pub mtime_ns: u64,
    pub inode: u64,
    pub device: u64,
}

impl From<MetadataIdentity> for CacheOutputIdentity {
    fn from(identity: MetadataIdentity) -> Self {
        Self {
            size: identity.size,
            mtime_ns: identity.mtime_ns,
            inode: identity.inode,
            device: identity.device,
        }
    }
}

impl CacheOutputIdentity {
    fn encode(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&self.size.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.mtime_ns.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.inode.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.device.to_le_bytes());
        bytes
    }
}

/// A complete decoded cache header. Fixed byte positions stay private to this
/// crate; writers and in-place repair code use the encoding and patch APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheHeader {
    pub entry_count: usize,
    pub args_hash: u64,
    pub rename_args_hash: u64,
    pub output: CacheOutputIdentity,
    pub notes_offset: usize,
    pub notes_len: usize,
    pub build_id_offset: u64,
    pub build_id_len: u32,
    pub build_id_kind: u8,
    pub incremental: bool,
    pub recent_relink: bool,
}

impl CacheHeader {
    pub fn data_offset(entry_count: usize) -> Option<usize> {
        ENTRIES_OFFSET.checked_add(entry_count.checked_mul(ENTRY_LEN)?)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < ENTRIES_OFFSET || &data[..8] != MAGIC {
            return None;
        }
        let running_exe = exe_identity();
        if rd_u32(data, 8)? as usize != ENTRY_LEN
            || rd_u32(data, 12)? as usize != size_of::<GsymMeta>()
            || usize::try_from(rd_u64(data, 24)?).ok()? != data.len()
            || running_exe == 0
            || rd_u64(data, HEADER_EXE_ID)? != running_exe
        {
            return None;
        }
        let header = Self {
            entry_count: usize::try_from(rd_u64(data, 16)?).ok()?,
            args_hash: rd_u64(data, HEADER_ARGS)?,
            rename_args_hash: rd_u64(data, HEADER_RENAME_ARGS)?,
            output: CacheOutputIdentity {
                size: rd_u64(data, HEADER_OUT_SIZE)?,
                mtime_ns: rd_u64(data, HEADER_OUT_MTIME)?,
                inode: rd_u64(data, HEADER_OUT_INO)?,
                device: rd_u64(data, HEADER_OUT_DEV)?,
            },
            notes_offset: usize::try_from(rd_u64(data, HEADER_NOTES_OFF)?).ok()?,
            notes_len: usize::try_from(rd_u64(data, HEADER_NOTES_LEN)?).ok()?,
            build_id_offset: rd_u64(data, HEADER_BUILD_ID_OFF)?,
            build_id_len: rd_u32(data, HEADER_BUILD_ID_LEN)?,
            build_id_kind: data[HEADER_BUILD_ID_KIND],
            incremental: data[HEADER_INCREMENTAL] != 0,
            recent_relink: data[HEADER_RECENT_RELINK] != 0,
        };
        (Self::data_offset(header.entry_count)? <= data.len()).then_some(header)
    }

    pub fn decode_name_hash_keys(data: &[u8]) -> Option<[u64; NH_KEY_WORDS]> {
        let keys = data.get(HEADER_LEN..ENTRIES_OFFSET)?;
        let mut decoded = [0u64; NH_KEY_WORDS];
        for (i, key) in decoded.iter_mut().enumerate() {
            *key = rd_u64(keys, i * 8)?;
        }
        Some(decoded)
    }

    pub fn encode_into(self, name_hash_keys: &NameHashKeys, data: &mut [u8]) {
        debug_assert!(data.len() >= ENTRIES_OFFSET);
        data[..8].copy_from_slice(MAGIC);
        put_u32(data, 8, ENTRY_LEN as u32);
        put_u32(data, 12, size_of::<GsymMeta>() as u32);
        put_u64(data, 16, self.entry_count as u64);
        put_u64(data, 24, data.len() as u64);
        put_u64(data, HEADER_ARGS, self.args_hash);
        put_u64(data, HEADER_RENAME_ARGS, self.rename_args_hash);
        data[HEADER_OUT_SIZE..HEADER_OUT_SIZE + 32].copy_from_slice(&self.output.encode());
        put_u64(data, HEADER_NOTES_OFF, self.notes_offset as u64);
        put_u64(data, HEADER_NOTES_LEN, self.notes_len as u64);
        put_u64(data, HEADER_BUILD_ID_OFF, self.build_id_offset);
        put_u32(data, HEADER_BUILD_ID_LEN, self.build_id_len);
        data[HEADER_BUILD_ID_KIND] = self.build_id_kind;
        data[HEADER_INCREMENTAL] = self.incremental as u8;
        data[HEADER_RECENT_RELINK] = self.recent_relink as u8;
        put_u64(data, HEADER_EXE_ID, exe_identity());
        for (i, key) in name_hash_keys.words().iter().enumerate() {
            put_u64(data, HEADER_LEN + i * 8, *key);
        }
    }

    pub fn args_hash_patch(value: u64) -> CacheHeaderPatch<8> {
        CacheHeaderPatch::new(HEADER_ARGS, value.to_le_bytes())
    }

    pub fn rename_args_hash_patch(value: u64) -> CacheHeaderPatch<8> {
        CacheHeaderPatch::new(HEADER_RENAME_ARGS, value.to_le_bytes())
    }

    pub fn output_identity_patch(identity: impl Into<CacheOutputIdentity>) -> CacheHeaderPatch<32> {
        CacheHeaderPatch::new(HEADER_OUT_SIZE, identity.into().encode())
    }

    pub fn output_mtime_patch(value: u64) -> CacheHeaderPatch<8> {
        CacheHeaderPatch::new(HEADER_OUT_MTIME, value.to_le_bytes())
    }

    pub fn recent_relink_patch(value: bool) -> CacheHeaderPatch<1> {
        CacheHeaderPatch::new(HEADER_RECENT_RELINK, [value as u8])
    }
}

pub struct CacheHeaderPatch<const N: usize> {
    offset: usize,
    bytes: [u8; N],
}

impl<const N: usize> CacheHeaderPatch<N> {
    const fn new(offset: usize, bytes: [u8; N]) -> Self {
        Self { offset, bytes }
    }

    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub const fn bytes(&self) -> &[u8; N] {
        &self.bytes
    }
}

/// The fixed-width portion of one cache entry. Variable-sized data remains in
/// the main cache buffer and is addressed by these offsets and lengths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheEntryRecord {
    pub path_offset: usize,
    pub path_len: usize,
    pub size: u64,
    pub mtime_ns: u64,
    pub symbol_count: u32,
    pub first_global: u32,
    pub string_table_len: u64,
    pub metadata_offset: usize,
    pub symbol_table_hash: u64,
    pub metadata_count: usize,
    pub signature_offset: usize,
    pub signature_count: usize,
    pub section_lengths_offset: usize,
    pub section_lengths_count: usize,
    pub gc_precompute_offset: usize,
    pub gc_precompute_len: usize,
    pub merge_scan_offset: usize,
    pub merge_scan_len: usize,
    pub patch_offset: usize,
    pub patch_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCacheEntry {
    pub wire_offset: usize,
    pub record: CacheEntryRecord,
}

const _: [(); std::mem::size_of::<(usize, CacheEntryRecord)>()] =
    [(); std::mem::size_of::<DecodedCacheEntry>()];

impl CacheEntryRecord {
    pub fn decode_at(data: &[u8], index: usize) -> Option<DecodedCacheEntry> {
        let offset = entry_offset(index)?;
        let entry = data.get(offset..offset.checked_add(ENTRY_LEN)?)?;
        Some(DecodedCacheEntry {
            wire_offset: offset,
            record: Self {
                path_offset: usize::try_from(rd_u64(entry, ENTRY_PATH_OFF)?).ok()?,
                path_len: rd_u32(entry, ENTRY_PATH_LEN)? as usize,
                size: rd_u64(entry, ENTRY_SIZE)?,
                mtime_ns: rd_u64(entry, ENTRY_MTIME)?,
                symbol_count: rd_u32(entry, ENTRY_NSYMS)?,
                first_global: rd_u32(entry, ENTRY_FIRST_GLOBAL)?,
                string_table_len: rd_u64(entry, ENTRY_STRTAB_LEN)?,
                metadata_offset: usize::try_from(rd_u64(entry, ENTRY_META_OFF)?).ok()?,
                symbol_table_hash: rd_u64(entry, ENTRY_SYMTAB_HASH)?,
                metadata_count: rd_u32(entry, ENTRY_META_COUNT)? as usize,
                signature_offset: usize::try_from(rd_u64(entry, ENTRY_SIG_OFF)?).ok()?,
                signature_count: rd_u32(entry, ENTRY_SIG_COUNT)? as usize,
                section_lengths_offset: usize::try_from(rd_u64(entry, ENTRY_SECLENS_OFF)?).ok()?,
                section_lengths_count: rd_u32(entry, ENTRY_SECLENS_COUNT)? as usize,
                gc_precompute_offset: usize::try_from(rd_u64(entry, ENTRY_GCPRE_OFF)?).ok()?,
                gc_precompute_len: rd_u32(entry, ENTRY_GCPRE_LEN)? as usize,
                merge_scan_offset: usize::try_from(rd_u64(entry, ENTRY_MERGESCAN_OFF)?).ok()?,
                merge_scan_len: rd_u32(entry, ENTRY_MERGESCAN_LEN)? as usize,
                patch_offset: usize::try_from(rd_u64(entry, ENTRY_PATCH_OFF)?).ok()?,
                patch_len: rd_u32(entry, ENTRY_PATCH_LEN)? as usize,
            },
        })
    }

    pub fn encode_at(self, data: &mut [u8], index: usize) -> Option<usize> {
        let offset = entry_offset(index)?;
        let entry = data.get_mut(offset..offset.checked_add(ENTRY_LEN)?)?;
        put_u64(entry, ENTRY_PATH_OFF, self.path_offset as u64);
        put_u32(entry, ENTRY_PATH_LEN, u32::try_from(self.path_len).ok()?);
        put_u64(entry, ENTRY_SIZE, self.size);
        put_u64(entry, ENTRY_MTIME, self.mtime_ns);
        put_u32(entry, ENTRY_NSYMS, self.symbol_count);
        put_u32(entry, ENTRY_FIRST_GLOBAL, self.first_global);
        put_u64(entry, ENTRY_STRTAB_LEN, self.string_table_len);
        put_u64(entry, ENTRY_META_OFF, self.metadata_offset as u64);
        put_u64(entry, ENTRY_SYMTAB_HASH, self.symbol_table_hash);
        put_u32(
            entry,
            ENTRY_META_COUNT,
            u32::try_from(self.metadata_count).ok()?,
        );
        put_u64(entry, ENTRY_SIG_OFF, self.signature_offset as u64);
        put_u32(
            entry,
            ENTRY_SIG_COUNT,
            u32::try_from(self.signature_count).ok()?,
        );
        put_u64(entry, ENTRY_SECLENS_OFF, self.section_lengths_offset as u64);
        put_u32(
            entry,
            ENTRY_SECLENS_COUNT,
            u32::try_from(self.section_lengths_count).ok()?,
        );
        put_u64(entry, ENTRY_GCPRE_OFF, self.gc_precompute_offset as u64);
        put_u32(
            entry,
            ENTRY_GCPRE_LEN,
            u32::try_from(self.gc_precompute_len).ok()?,
        );
        put_u64(entry, ENTRY_MERGESCAN_OFF, self.merge_scan_offset as u64);
        put_u32(
            entry,
            ENTRY_MERGESCAN_LEN,
            u32::try_from(self.merge_scan_len).ok()?,
        );
        put_u64(entry, ENTRY_PATCH_OFF, self.patch_offset as u64);
        put_u32(entry, ENTRY_PATCH_LEN, u32::try_from(self.patch_len).ok()?);
        Some(offset)
    }

    pub fn mtime_field_offset(entry_offset: usize) -> Option<usize> {
        entry_offset.checked_add(ENTRY_MTIME)
    }
}

fn entry_offset(index: usize) -> Option<usize> {
    ENTRIES_OFFSET.checked_add(index.checked_mul(ENTRY_LEN)?)
}

#[inline]
fn put_u32(data: &mut [u8], offset: usize, value: u32) {
    data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[inline]
fn put_u64(data: &mut [u8], offset: usize, value: u64) {
    data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

const NOTES_HEADER_LEN: usize = 16;
const NOTE_RECORD_HEADER_LEN: usize = 32;
const PATH_RECORD_HEADER_LEN: usize = 8;

fn align8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|value| value & !7)
}

pub struct CacheNoteRecord<'a> {
    pub path: &'a str,
    pub size: u64,
    pub mtime_ns: u64,
    pub content_hash: u64,
}

pub fn cache_notes_encoded_len<N, M, D, NP, MP, DP>(
    notes: N,
    misses: M,
    direct_inputs: D,
) -> Option<usize>
where
    N: Iterator<Item = NP>,
    M: Iterator<Item = MP>,
    D: Iterator<Item = DP>,
    NP: AsRef<str>,
    MP: AsRef<str>,
    DP: AsRef<str>,
{
    let mut len = NOTES_HEADER_LEN;
    for path in notes {
        len = len
            .checked_add(NOTE_RECORD_HEADER_LEN)?
            .checked_add(path.as_ref().len())?;
        len = align8(len)?;
    }
    for path in misses {
        len = len
            .checked_add(PATH_RECORD_HEADER_LEN)?
            .checked_add(path.as_ref().len())?;
        len = align8(len)?;
    }
    for path in direct_inputs {
        len = len
            .checked_add(PATH_RECORD_HEADER_LEN)?
            .checked_add(path.as_ref().len())?;
        len = align8(len)?;
    }
    Some(len)
}

/// Encode the variable-width notes manifest. Callers size `data` with
/// `cache_notes_encoded_len`; all hashing stays in the teardown caller so the
/// wire-format crate never reads input files or adds work to the link path.
pub fn encode_cache_notes<'a, N, M, D, MP, DP>(
    mut notes: N,
    mut misses: M,
    mut direct_inputs: D,
    data: &mut [u8],
) -> Option<()>
where
    N: ExactSizeIterator<Item = CacheNoteRecord<'a>>,
    M: ExactSizeIterator<Item = MP>,
    D: ExactSizeIterator<Item = DP>,
    MP: AsRef<str>,
    DP: AsRef<str>,
{
    let note_count = u32::try_from(notes.len()).ok()?;
    let miss_count = u32::try_from(misses.len()).ok()?;
    let direct_count = u32::try_from(direct_inputs.len()).ok()?;
    data.get(..NOTES_HEADER_LEN)?;
    put_u32(data, 0, note_count);
    put_u32(data, 4, miss_count);
    put_u32(data, 8, direct_count);
    let mut offset = NOTES_HEADER_LEN;
    for note in &mut notes {
        let path_len = u32::try_from(note.path.len()).ok()?;
        let record_end = offset.checked_add(NOTE_RECORD_HEADER_LEN)?;
        data.get(offset..record_end)?;
        put_u32(data, offset, path_len);
        put_u64(data, offset + 8, note.size);
        put_u64(data, offset + 16, note.mtime_ns);
        put_u64(data, offset + 24, note.content_hash);
        let path_end = record_end.checked_add(note.path.len())?;
        data.get_mut(record_end..path_end)?
            .copy_from_slice(note.path.as_bytes());
        offset = align8(path_end)?;
    }
    for path in &mut misses {
        let path = path.as_ref();
        let path_len = u32::try_from(path.len()).ok()?;
        let record_end = offset.checked_add(PATH_RECORD_HEADER_LEN)?;
        data.get(offset..record_end)?;
        put_u32(data, offset, path_len);
        let path_end = record_end.checked_add(path.len())?;
        data.get_mut(record_end..path_end)?
            .copy_from_slice(path.as_bytes());
        offset = align8(path_end)?;
    }
    for path in &mut direct_inputs {
        let path = path.as_ref();
        let path_len = u32::try_from(path.len()).ok()?;
        let record_end = offset.checked_add(PATH_RECORD_HEADER_LEN)?;
        data.get(offset..record_end)?;
        put_u32(data, offset, path_len);
        let path_end = record_end.checked_add(path.len())?;
        data.get_mut(record_end..path_end)?
            .copy_from_slice(path.as_bytes());
        offset = align8(path_end)?;
    }
    (offset == data.len()).then_some(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheNotesCounts {
    pub notes: usize,
    pub misses: usize,
    pub direct_inputs: usize,
}

pub struct CacheNoteView<'a> {
    pub path: &'a str,
    pub size: u64,
    pub mtime_ns: u64,
    pub content_hash: u64,
    pub size_field_offset: usize,
    pub mtime_field_offset: usize,
    pub content_hash_field_offset: usize,
    pub path_field_offset: usize,
}

pub struct CachePathView<'a> {
    pub path: &'a str,
    pub field_offset: usize,
}

/// Checked cursor over a cache notes manifest. It exposes semantic fields and
/// absolute repair positions without exposing the record's byte geometry.
pub struct CacheNotesCursor<'a> {
    data: &'a [u8],
    file_offset: usize,
    position: usize,
}

pub struct DecodedCacheNotes<'a> {
    pub cursor: CacheNotesCursor<'a>,
    pub counts: CacheNotesCounts,
}

const _: [(); std::mem::size_of::<(CacheNotesCursor<'static>, CacheNotesCounts)>()] =
    [(); std::mem::size_of::<DecodedCacheNotes<'static>>()];

impl<'a> DecodedCacheNotes<'a> {
    pub fn decode(data: &'a [u8], file_offset: usize) -> Option<Self> {
        if data.len() < NOTES_HEADER_LEN {
            return None;
        }
        let counts = CacheNotesCounts {
            notes: rd_u32(data, 0)? as usize,
            misses: rd_u32(data, 4)? as usize,
            direct_inputs: rd_u32(data, 8)? as usize,
        };
        let minimum_payload = counts
            .notes
            .checked_mul(NOTE_RECORD_HEADER_LEN)?
            .checked_add(
                counts
                    .misses
                    .checked_add(counts.direct_inputs)?
                    .checked_mul(PATH_RECORD_HEADER_LEN)?,
            )?;
        if minimum_payload > data.len() - NOTES_HEADER_LEN {
            return None;
        }
        Some(DecodedCacheNotes {
            cursor: CacheNotesCursor {
                data,
                file_offset,
                position: NOTES_HEADER_LEN,
            },
            counts,
        })
    }
}

impl<'a> CacheNotesCursor<'a> {
    pub fn next_note(&mut self) -> Option<CacheNoteView<'a>> {
        let record_offset = self.position;
        let header_end = record_offset.checked_add(NOTE_RECORD_HEADER_LEN)?;
        if header_end > self.data.len() {
            return None;
        }
        let path_len = rd_u32(self.data, record_offset)? as usize;
        let path_end = header_end.checked_add(path_len)?;
        let path = std::str::from_utf8(self.data.get(header_end..path_end)?).ok()?;
        self.position = path_end.next_multiple_of(8);
        if self.position > self.data.len() {
            return None;
        }
        let field_offset = |relative: usize| {
            self.file_offset
                .checked_add(record_offset)?
                .checked_add(relative)
        };
        Some(CacheNoteView {
            path,
            size: rd_u64(self.data, record_offset + 8)?,
            mtime_ns: rd_u64(self.data, record_offset + 16)?,
            content_hash: rd_u64(self.data, record_offset + 24)?,
            size_field_offset: field_offset(8)?,
            mtime_field_offset: field_offset(16)?,
            content_hash_field_offset: field_offset(24)?,
            path_field_offset: self.file_offset.checked_add(header_end)?,
        })
    }

    pub fn next_path(&mut self) -> Option<CachePathView<'a>> {
        let record_offset = self.position;
        let path_offset = record_offset.checked_add(PATH_RECORD_HEADER_LEN)?;
        if path_offset > self.data.len() {
            return None;
        }
        let path_len = rd_u32(self.data, record_offset)? as usize;
        let path_end = path_offset.checked_add(path_len)?;
        let path = std::str::from_utf8(self.data.get(path_offset..path_end)?).ok()?;
        self.position = path_end.next_multiple_of(8);
        if self.position > self.data.len() {
            return None;
        }
        Some(CachePathView {
            path,
            field_offset: self.file_offset.checked_add(path_offset)?,
        })
    }

    pub fn is_finished(&self) -> bool {
        self.position == self.data.len()
    }
}

/// Identity of a whole regular input file, as the load path saw it.
#[derive(Clone, Copy)]
pub struct Key<'link> {
    pub path: &'link str,
    pub mtime_ns: u64,
}

pub struct EntryView<'link> {
    pub size: u64,
    pub mtime_ns: u64,
    pub nsyms: u32,
    pub first_global: u32,
    pub strtab_len: u64,
    pub symtab_hash: u64,
    pub meta: &'link [GsymMeta],
    pub sig: &'link [GsymMeta],
    pub seclens: &'link [SectionNameLength],
    pub gcpre: &'link [u8],
    pub mergescan: &'link [u8],
    /// Patch-support blob (written by `PatchBlobPlan`); empty when absent.
    pub patch: &'link [u8],
    /// Absolute file offset of this entry's fixed record, for in-place
    /// mtime repair after a successful patch.
    pub entry_off: usize,
    /// Absolute cache-file path field, rewritten after a content-proven
    /// same-length positional rename.
    pub path_off: usize,
    pub path_len: usize,
    /// Set when this entry passed all validators during THIS run's parse;
    /// gates the gc-precompute and merge-scan blobs, consumed after parse.
    pub validated: AtomicBool,
}

pub struct Loaded<'link> {
    pub index: rustc_hash::FxHashMap<&'link [u8], EntryView<'link>>,
    /// Null-link header state from the previous link (see module docs).
    pub args_hash: u64,
    pub rename_args_hash: u64,
    pub out_size: u64,
    pub out_mtime_ns: u64,
    pub out_ino: u64,
    pub out_dev: u64,
    pub notes: &'link [u8],
    /// Absolute file offset of `notes`, for in-place field repairs.
    pub notes_off: usize,
    /// Base address of the cache mapping, for slice -> file-offset math.
    pub base: usize,
    pub bid_off: u64,
    pub bid_len: u32,
    pub bid_kind: u8,
    pub incremental: bool,
    pub recent_relink: bool,
}
/// One merge section's scan result, recorded for the cache rewrite. The
/// byte slices are Pod casts of the arena (or cache-mmap) tables.
#[derive(Clone, Copy)]
pub struct MergeScanSec<'link> {
    pub shndx: SectionId,
    pub nfrags: u32,
    pub offsets: &'link [u8],
    pub frags: &'link [u8],
}

/// Identity of the running bald binary: size and mtime of /proc/self/exe,
/// mixed. The same stat-based standard the cache already applies to input
/// files. 0 when unavailable, which simply never matches a stored id.
pub fn exe_identity() -> u64 {
    static ID: OnceLock<u64> = OnceLock::new();
    *ID.get_or_init(|| {
        // `current_exe`, not /proc/self/exe: there is no /proc on macOS, so
        // the metadata call failed there and this returned 0 for every build.
        // A stored 0 then matched the running 0 and the guard passed, which
        // made the whole check inert on exactly the platform where it was
        // needed — a rebuilt linker kept being handed the previous binary's
        // cache, so source changes appeared to have no effect.
        let Ok(exe) = std::env::current_exe() else {
            return 0;
        };
        let Ok(file) = std::fs::File::open(exe) else {
            return 0;
        };
        let Ok(m) = file.metadata() else {
            return 0;
        };
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        #[cfg(unix)]
        let identity = metadata_identity(&m);
        #[cfg(windows)]
        let Some(identity) = file_identity(&file, &m) else {
            return 0;
        };
        for v in [
            identity.size,
            identity.mtime_ns,
            identity.inode,
            identity.device,
        ] {
            h = (h ^ v).wrapping_mul(0x0000_0100_0000_01B3);
        }
        h | 1
    })
}

pub fn load<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    path: &std::path::Path,
) -> Option<Loaded<'link>> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: standard mmap caveat; a concurrently rewritten cache is
    // replaced by rename, so an open mapping stays consistent.
    let mmap = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let data: &[u8] = &mmap;
    let header = CacheHeader::decode(data)?;
    // Install the cache's NH keys before any name is hashed; if keys were
    // somehow fixed already (they cannot be at init time), the cached
    // confirm values would be for the wrong keys — drop the cache.
    let keys = CacheHeader::decode_name_hash_keys(data)?;
    if !storage.name_hash().install(&keys) {
        return None;
    }
    let count = header.entry_count;
    let data: &'link [u8] = storage.retain(mmap);
    let notes_off = header.notes_offset;
    let notes_len = header.notes_len;
    let notes: &'link [u8] = if notes_len > 0
        && notes_off
            .checked_add(notes_len)
            .is_some_and(|end| end <= data.len())
    {
        &data[notes_off..notes_off + notes_len]
    } else {
        &[]
    };
    let mut index = rustc_hash::FxHashMap::default();
    index.reserve(count);
    for i in 0..count {
        let decoded = CacheEntryRecord::decode_at(data, i)?;
        let entry_off = decoded.wire_offset;
        let entry = decoded.record;
        let path_off = entry.path_offset;
        let path_len = entry.path_len;
        let meta_off = entry.metadata_offset;
        let meta_count = entry.metadata_count;
        let meta_len = meta_count.checked_mul(size_of::<GsymMeta>())?;
        let sig_off = entry.signature_offset;
        let sig_count = entry.signature_count;
        let sig_len = sig_count.checked_mul(size_of::<GsymMeta>())?;
        let sl_off = entry.section_lengths_offset;
        let sl_count = entry.section_lengths_count;
        let sl_len = sl_count.checked_mul(size_of::<u32>())?;
        let gp_off = entry.gc_precompute_offset;
        let gp_len = entry.gc_precompute_len;
        let ms_off = entry.merge_scan_offset;
        let ms_len = entry.merge_scan_len;
        let pb_off = entry.patch_offset;
        let pb_len = entry.patch_len;
        if path_off.checked_add(path_len)? > data.len()
            || !meta_off.is_multiple_of(align_of::<GsymMeta>())
            || meta_off.checked_add(meta_len)? > data.len()
            || !sig_off.is_multiple_of(align_of::<GsymMeta>())
            || sig_off.checked_add(sig_len)? > data.len()
            || !sl_off.is_multiple_of(align_of::<SectionNameLength>())
            || sl_off.checked_add(sl_len)? > data.len()
            || !gp_off.is_multiple_of(8)
            || gp_off.checked_add(gp_len)? > data.len()
            || !ms_off.is_multiple_of(8)
            || ms_off.checked_add(ms_len)? > data.len()
            || !pb_off.is_multiple_of(8)
            || pb_off.checked_add(pb_len)? > data.len()
        {
            return None;
        }
        let meta: &'link [GsymMeta] = bytemuck::cast_slice(&data[meta_off..meta_off + meta_len]);
        let sig: &'link [GsymMeta] = bytemuck::cast_slice(&data[sig_off..sig_off + sig_len]);
        let seclens: &'link [SectionNameLength] =
            bytemuck::cast_slice(&data[sl_off..sl_off + sl_len]);
        let gcpre: &'link [u8] = &data[gp_off..gp_off + gp_len];
        let mergescan: &'link [u8] = &data[ms_off..ms_off + ms_len];
        let patch: &'link [u8] = &data[pb_off..pb_off + pb_len];
        index.insert(
            &data[path_off..path_off + path_len],
            EntryView {
                size: entry.size,
                mtime_ns: entry.mtime_ns,
                nsyms: entry.symbol_count,
                first_global: entry.first_global,
                strtab_len: entry.string_table_len,
                symtab_hash: entry.symbol_table_hash,
                meta,
                sig,
                seclens,
                gcpre,
                mergescan,
                patch,
                entry_off,
                path_off,
                path_len,
                validated: AtomicBool::new(false),
            },
        );
    }
    Some(Loaded {
        index,
        args_hash: header.args_hash,
        rename_args_hash: header.rename_args_hash,
        out_size: header.output.size,
        out_mtime_ns: header.output.mtime_ns,
        out_ino: header.output.inode,
        out_dev: header.output.device,
        notes,
        notes_off,
        base: data.as_ptr() as usize,
        bid_off: header.build_id_offset,
        bid_len: header.build_id_len,
        bid_kind: header.build_id_kind,
        incremental: header.incremental,
        recent_relink: header.recent_relink,
    })
}

#[cfg(test)]
mod wire_format_tests {
    use super::*;

    #[test]
    fn gc_precompute_layout_requires_representable_structure() {
        let empty_offsets = GcPreParts {
            edges: &[],
            offsets: &[],
            referenced: &[],
            rank: &[0],
            pinned: &[],
            fdes: &[],
        };
        assert!(empty_offsets.encode_plan().is_none());

        let mismatched_rank = GcPreParts {
            offsets: &[0],
            rank: &[],
            ..empty_offsets
        };
        assert!(mismatched_rank.encode_plan().is_none());

        let valid = GcPreParts {
            offsets: &[0],
            rank: &[0],
            ..empty_offsets
        }
        .encode_plan()
        .unwrap();
        let mut short = vec![0; valid.encoded_len() - 1];
        assert!(valid.encode_into(&mut short).is_none());
        let mut exact = vec![0; valid.encoded_len()];
        valid.encode_into(&mut exact).unwrap();
        assert!(GcPreParts::decode(&exact, 0, 0).is_some());
    }
    use bald_input_name::NameHashContext;

    #[test]
    fn header_and_entry_codec_preserve_the_existing_wire_layout() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let data_offset = CacheHeader::data_offset(1).unwrap();
        let mut data = vec![0u8; data_offset + 64];
        let header = CacheHeader {
            entry_count: 1,
            args_hash: 0x11,
            rename_args_hash: 0x22,
            output: CacheOutputIdentity {
                size: 0x33,
                mtime_ns: 0x44,
                inode: 0x55,
                device: 0x66,
            },
            notes_offset: data_offset,
            notes_len: 64,
            build_id_offset: 0x77,
            build_id_len: 20,
            build_id_kind: 1,
            incremental: true,
            recent_relink: false,
        };
        header.encode_into(keys, &mut data);
        let entry = CacheEntryRecord {
            path_offset: data_offset,
            path_len: 9,
            size: 101,
            mtime_ns: 202,
            symbol_count: 303,
            first_global: 4,
            string_table_len: 505,
            metadata_offset: data_offset + 8,
            symbol_table_hash: 606,
            metadata_count: 7,
            signature_offset: data_offset + 16,
            signature_count: 8,
            section_lengths_offset: data_offset + 24,
            section_lengths_count: 9,
            gc_precompute_offset: data_offset + 32,
            gc_precompute_len: 10,
            merge_scan_offset: data_offset + 40,
            merge_scan_len: 11,
            patch_offset: data_offset + 48,
            patch_len: 12,
        };
        let entry_offset = entry.encode_at(&mut data, 0).unwrap();

        assert_eq!(CacheHeader::decode(&data), Some(header));
        assert_eq!(
            CacheHeader::decode_name_hash_keys(&data).unwrap(),
            *keys.words()
        );
        assert_eq!(
            CacheEntryRecord::decode_at(&data, 0),
            Some(DecodedCacheEntry {
                wire_offset: entry_offset,
                record: entry,
            })
        );
        assert_eq!(rd_u64(&data, 32), Some(header.args_hash));
        assert_eq!(rd_u64(&data, 40), Some(header.output.size));
        assert_eq!(rd_u64(&data, entry_offset + 24), Some(entry.mtime_ns));

        let patch = CacheHeader::output_mtime_patch(909);
        data[patch.offset()..patch.offset() + patch.bytes().len()].copy_from_slice(patch.bytes());
        assert_eq!(CacheHeader::decode(&data).unwrap().output.mtime_ns, 909);
    }

    #[test]
    fn notes_codec_returns_semantic_repair_offsets() {
        let encoded_len = cache_notes_encoded_len(
            ["object.o"].into_iter(),
            ["missing.a"].into_iter(),
            ["direct.o"].into_iter(),
        )
        .unwrap();
        let mut data = vec![0u8; encoded_len];
        encode_cache_notes(
            [CacheNoteRecord {
                path: "object.o",
                size: 10,
                mtime_ns: 20,
                content_hash: 30,
            }]
            .into_iter(),
            ["missing.a"].into_iter(),
            ["direct.o"].into_iter(),
            &mut data,
        )
        .unwrap();

        let file_offset = 1_000;
        let decoded = DecodedCacheNotes::decode(&data, file_offset).unwrap();
        let mut cursor = decoded.cursor;
        let counts = decoded.counts;
        assert_eq!(counts.notes, 1);
        assert_eq!(counts.misses, 1);
        assert_eq!(counts.direct_inputs, 1);
        let note = cursor.next_note().unwrap();
        assert_eq!(note.path, "object.o");
        assert_eq!(note.size_field_offset, file_offset + 24);
        assert_eq!(note.mtime_field_offset, file_offset + 32);
        assert_eq!(note.content_hash_field_offset, file_offset + 40);
        assert_eq!(note.path_field_offset, file_offset + 48);
        assert_eq!(cursor.next_path().unwrap().path, "missing.a");
        assert_eq!(cursor.next_path().unwrap().path, "direct.o");
        assert!(cursor.is_finished());
    }

    #[test]
    fn notes_decoder_rejects_impossible_counts_before_allocating() {
        let mut data = [0u8; NOTES_HEADER_LEN];
        data[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(DecodedCacheNotes::decode(&data, 0).is_none());
    }
}
