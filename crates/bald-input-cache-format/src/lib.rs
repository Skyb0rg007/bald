use bald_binary_read::{read_u32_le as rd_u32, read_u64_le as rd_u64};
use bald_input_cache_check::{blob_check, table_check};
#[cfg(windows)]
use bald_input_name::file_identity;
#[cfg(unix)]
use bald_input_name::metadata_identity;
use bald_input_name::{MetadataIdentity, NH_KEY_WORDS, NameHashKeys};
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, SectionId, SectionNameLength};
use rustc_hash::FxHashMap;
use std::mem::{align_of, size_of};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;

const MAGIC: &[u8; 8] = b"BALDHCD\0";
/// Cache header: [0..8] magic, [8..12] entry len, [12..16] GsymMeta size,
/// [16..24] entry count, [24..32] total file len, [32..40] args hash
/// (0 = null path disabled), [40..44] the notes blob's `blob_check`,
/// rewritten with every note field, [44..60] full-record generation,
/// [60..72] reserved, [72..80] notes
/// blob offset, [80..88] notes blob len, [88..96] build-id descriptor
/// offset in the output, [96..100] its length, [100..101] its kind,
/// [101..102] incremental mode, [102..103] recent fast-relink hint,
/// [103..104] symbol-size relocations present,
/// [104..112] linker identity (see `exe_identity`), [112..120] command
/// identity with direct input paths replaced by positional markers,
/// [120..200] the output's identity: size, mtime_ns, ctime_ns, ino, dev,
/// then its digest's kind, the build-ID offset it hashed as zeros and the
/// 20-byte digest (see `OutputDigest`; one contiguous field, rewritten last
/// as a commit marker; a null link rewrites the two times).
const HEADER_LEN: usize = 200;
const HEADER_ARGS: usize = 32;
const HEADER_GENERATION: usize = 44;
const HEADER_OUT_SIZE: usize = 120;
const HEADER_OUT_MTIME: usize = 128;
const HEADER_OUT_CTIME: usize = 136;
const HEADER_OUT_INO: usize = 144;
const HEADER_OUT_DEV: usize = 152;
const HEADER_OUT_DIGEST: usize = 160;
const OUTPUT_FIELD_LEN: usize = HEADER_LEN - HEADER_OUT_SIZE;
const HEADER_NOTES_CHECK: usize = 40;
const HEADER_NOTES_OFF: usize = 72;
const HEADER_NOTES_LEN: usize = 80;
const HEADER_BUILD_ID_OFF: usize = 88;
const HEADER_BUILD_ID_LEN: usize = 96;
const HEADER_BUILD_ID_KIND: usize = 100; // 0 = none, 1 = content hash, 2 = explicit
/// Identity of the bald binary that wrote this cache.
///
/// The per-file tables here are derived by linker code — fragment shard
/// layouts, `GsymMeta` contents, merge-scan blob geometry — so a cache written
/// by a different build can be internally consistent and still be misparsed by
/// this one. Every other validator checks the inputs, not the linker. A cache
/// is therefore only served to the binary that wrote it, at the cost of one
/// full relink after every linker rebuild.
const HEADER_EXE_ID: usize = 104;
const HEADER_RENAME_ARGS: usize = 112;
const HEADER_INCREMENTAL: usize = 101; // layout had --incremental slack
const HEADER_SIZE_RELOCATIONS: usize = 103;
const HEADER_RECENT_RELINK: usize = 102; // repeated-warm routing hint
/// The NH key material sits right after the header: the cached confirm
/// hashes are functions of these keys, so a warm run installs them into its
/// link-owned name-hash context before hashing anything.
const KEYS_LEN: usize = NH_KEY_WORDS * 8;
const ENTRY_LEN: usize = 152;
const ENTRIES_OFFSET: usize = HEADER_LEN + KEYS_LEN;

const ENTRY_PATH_OFF: usize = 0;
const ENTRY_PATH_LEN: usize = 8;
/// The input's `NoteTime::stamp` (ino and ctime): with size and mtime, what
/// lets its cached tables be served without reading it again.
const ENTRY_STAMP: usize = 12;
const ENTRY_SIZE: usize = 16;
const ENTRY_MTIME: usize = 24;
const ENTRY_NSYMS: usize = 32;
const ENTRY_FIRST_GLOBAL: usize = 36;
const ENTRY_STRTAB_LEN: usize = 40;
const ENTRY_META_OFF: usize = 48;
const ENTRY_SYMTAB_HASH: usize = 56;
const ENTRY_META_COUNT: usize = 64;
/// `table_check` of the entry's derived tables and the NH keys.
const ENTRY_TABLE_CHECK: usize = 68;
const ENTRY_SIG_OFF: usize = 72;
const ENTRY_SIG_COUNT: usize = 80;
/// `blob_check` of the patch blob, refreshed by every patch that edits it.
const ENTRY_PATCH_CHECK: usize = 84;
const ENTRY_SECLENS_OFF: usize = 88;
const ENTRY_SECLENS_COUNT: usize = 96;
const ENTRY_GCPRE_OFF: usize = 104;
const ENTRY_GCPRE_LEN: usize = 112;
const ENTRY_MERGESCAN_OFF: usize = 120;
const ENTRY_MERGESCAN_LEN: usize = 128;
const ENTRY_PATCH_OFF: usize = 136;
const ENTRY_PATCH_LEN: usize = 144;

/// The output as a link left it: its identity, and its ctime, which an
/// in-place edit moves even when it puts the mtime back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheOutputIdentity {
    size: u64,
    mtime_ns: u64,
    inode: u64,
    device: u64,
    ctime_ns: u64,
    digest: Option<OutputDigest>,
}

/// A digest of the output's bytes (`bald_output_digest`), recorded with its
/// identity on a filesystem with coarse timestamps: an in-place rewrite at
/// the same size later in their tick leaves every time as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputDigest {
    /// Where a content-hash build ID sits in the output, hashed as zeros:
    /// the ID is then this digest, and recording it costs no pass.
    build_id_at: Option<u64>,
    bytes: [u8; OUTPUT_DIGEST_LEN],
}

pub const OUTPUT_DIGEST_LEN: usize = 20;

impl OutputDigest {
    pub fn new(build_id_at: Option<u64>, bytes: [u8; OUTPUT_DIGEST_LEN]) -> Self {
        Self { build_id_at, bytes }
    }

    pub fn build_id_at(self) -> Option<u64> {
        self.build_id_at
    }

    pub fn bytes(self) -> [u8; OUTPUT_DIGEST_LEN] {
        self.bytes
    }

    /// [kind (0 none, 1 whole output, 2 build ID zeroed), offset, digest].
    fn encode(digest: Option<Self>) -> [u8; 40] {
        let mut bytes = [0u8; 40];
        if let Some(digest) = digest {
            bytes[0] = 1 + digest.build_id_at.is_some() as u8;
            bytes[8..16].copy_from_slice(&digest.build_id_at.unwrap_or(0).to_le_bytes());
            bytes[16..36].copy_from_slice(&digest.bytes);
        }
        bytes
    }

    fn decode(data: &[u8]) -> Option<Option<Self>> {
        let field = data.get(HEADER_OUT_DIGEST..HEADER_LEN)?;
        let offset = rd_u64(field, 8)?;
        let bytes = field[16..36].try_into().ok()?;
        Some(match field[0] {
            1 => Some(Self::new(None, bytes)),
            2 => Some(Self::new(Some(offset), bytes)),
            _ => None,
        })
    }
}

impl CacheOutputIdentity {
    pub fn new(identity: MetadataIdentity, ctime_ns: u64) -> Self {
        Self {
            size: identity.size,
            mtime_ns: identity.mtime_ns,
            inode: identity.inode,
            device: identity.device,
            ctime_ns,
            digest: None,
        }
    }

    /// Whether the times show a filesystem tick (see
    /// `bald_input_name::timestamp_tick`): a rewrite within it would not
    /// move them, so only the digest proves the output unchanged.
    pub fn coarse(self) -> bool {
        // Windows has no ctime: there the mtime, which bald sets, shows it.
        let changed = if cfg!(windows) {
            self.mtime_ns
        } else {
            self.ctime_ns
        };
        let since = std::time::Duration::from_nanos(changed);
        !bald_input_name::timestamp_tick(since).is_zero()
    }

    pub fn digest(self) -> Option<OutputDigest> {
        self.digest
    }

    pub fn with_digest(self, digest: Option<OutputDigest>) -> Self {
        Self { digest, ..self }
    }

    /// An identity no file has (no size reaches `u64::MAX`), for an output
    /// the cache must not vouch for: every proof's identity check misses,
    /// while the input tables recorded with it stay usable.
    pub fn disowned(self) -> Self {
        Self {
            size: u64::MAX,
            digest: None,
            ..self
        }
    }

    /// The output at `metadata` (see `bald_input_cache_io::stat_path`).
    pub fn of(metadata: &std::fs::Metadata, identity: MetadataIdentity) -> Self {
        Self::new(identity, bald_input_name::change_time_ns(metadata))
    }

    pub fn identity(self) -> MetadataIdentity {
        MetadataIdentity {
            size: self.size,
            mtime_ns: self.mtime_ns,
            inode: self.inode,
            device: self.device,
        }
    }

    pub fn ctime_ns(self) -> u64 {
        self.ctime_ns
    }

    fn encode(self) -> [u8; OUTPUT_FIELD_LEN] {
        let mut bytes = [0u8; OUTPUT_FIELD_LEN];
        bytes[40..].copy_from_slice(&OutputDigest::encode(self.digest));
        for (i, value) in [
            self.size,
            self.mtime_ns,
            self.ctime_ns,
            self.inode,
            self.device,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
}

/// A complete decoded cache header. Fixed byte positions stay private to this
/// crate; writers and in-place repair code use the encoding and patch APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheHeader {
    pub generation: [u8; 16],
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
    pub size_relocations: bool,
}

impl CacheHeader {
    pub fn data_offset(entry_count: usize) -> Option<usize> {
        ENTRIES_OFFSET.checked_add(entry_count.checked_mul(ENTRY_LEN)?)
    }

    fn decode(data: &[u8]) -> Option<Self> {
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
            generation: data
                .get(HEADER_GENERATION..HEADER_GENERATION + 16)?
                .try_into()
                .ok()?,
            entry_count: usize::try_from(rd_u64(data, 16)?).ok()?,
            args_hash: rd_u64(data, HEADER_ARGS)?,
            rename_args_hash: rd_u64(data, HEADER_RENAME_ARGS)?,
            output: CacheOutputIdentity {
                size: rd_u64(data, HEADER_OUT_SIZE)?,
                mtime_ns: rd_u64(data, HEADER_OUT_MTIME)?,
                inode: rd_u64(data, HEADER_OUT_INO)?,
                device: rd_u64(data, HEADER_OUT_DEV)?,
                ctime_ns: rd_u64(data, HEADER_OUT_CTIME)?,
                digest: OutputDigest::decode(data)?,
            },
            notes_offset: usize::try_from(rd_u64(data, HEADER_NOTES_OFF)?).ok()?,
            notes_len: usize::try_from(rd_u64(data, HEADER_NOTES_LEN)?).ok()?,
            build_id_offset: rd_u64(data, HEADER_BUILD_ID_OFF)?,
            build_id_len: rd_u32(data, HEADER_BUILD_ID_LEN)?,
            build_id_kind: data[HEADER_BUILD_ID_KIND],
            incremental: data[HEADER_INCREMENTAL] != 0,
            recent_relink: data[HEADER_RECENT_RELINK] != 0,
            size_relocations: data[HEADER_SIZE_RELOCATIONS] != 0,
        };
        (Self::data_offset(header.entry_count)? <= data.len()).then_some(header)
    }

    fn decode_name_hash_keys(data: &[u8]) -> Option<[u64; NH_KEY_WORDS]> {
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
        data[HEADER_GENERATION..HEADER_GENERATION + 16].copy_from_slice(&self.generation);
        put_u32(data, 8, ENTRY_LEN as u32);
        put_u32(data, 12, size_of::<GsymMeta>() as u32);
        put_u64(data, 16, self.entry_count as u64);
        put_u64(data, 24, data.len() as u64);
        put_u64(data, HEADER_ARGS, self.args_hash);
        put_u64(data, HEADER_RENAME_ARGS, self.rename_args_hash);
        data[HEADER_OUT_SIZE..HEADER_LEN].copy_from_slice(&self.output.encode());
        put_u64(data, HEADER_NOTES_OFF, self.notes_offset as u64);
        put_u64(data, HEADER_NOTES_LEN, self.notes_len as u64);
        put_u64(data, HEADER_BUILD_ID_OFF, self.build_id_offset);
        put_u32(data, HEADER_BUILD_ID_LEN, self.build_id_len);
        data[HEADER_BUILD_ID_KIND] = self.build_id_kind;
        data[HEADER_INCREMENTAL] = self.incremental as u8;
        data[HEADER_RECENT_RELINK] = self.recent_relink as u8;
        data[HEADER_SIZE_RELOCATIONS] = self.size_relocations as u8;
        put_u64(data, HEADER_EXE_ID, exe_identity());
        for (i, key) in name_hash_keys.words().iter().enumerate() {
            put_u64(data, HEADER_LEN + i * 8, *key);
        }
    }

    pub fn generation_patch(value: [u8; 16]) -> CacheHeaderPatch<16> {
        CacheHeaderPatch::new(HEADER_GENERATION, value)
    }

    pub fn args_hash_patch(value: u64) -> CacheHeaderPatch<8> {
        CacheHeaderPatch::new(HEADER_ARGS, value.to_le_bytes())
    }

    pub fn rename_args_hash_patch(value: u64) -> CacheHeaderPatch<8> {
        CacheHeaderPatch::new(HEADER_RENAME_ARGS, value.to_le_bytes())
    }

    pub fn output_identity_patch(
        identity: CacheOutputIdentity,
    ) -> CacheHeaderPatch<OUTPUT_FIELD_LEN> {
        CacheHeaderPatch::new(HEADER_OUT_SIZE, identity.encode())
    }

    /// The output's mtime and ctime, which a null link's touch moves.
    pub fn output_times_patch(mtime_ns: u64, ctime_ns: u64) -> CacheHeaderPatch<16> {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&mtime_ns.to_le_bytes());
        bytes[8..].copy_from_slice(&ctime_ns.to_le_bytes());
        CacheHeaderPatch::new(HEADER_OUT_MTIME, bytes)
    }

    pub fn recent_relink_patch(value: bool) -> CacheHeaderPatch<1> {
        CacheHeaderPatch::new(HEADER_RECENT_RELINK, [value as u8])
    }

    /// The bytes before the entries: what [`Self::notes_span`] reads.
    pub const PREFIX_LEN: usize = HEADER_LEN;

    /// The notes blob's (offset, len), from a cache's first
    /// [`Self::PREFIX_LEN`] bytes.
    pub fn notes_span(prefix: &[u8]) -> Option<(usize, usize)> {
        Some((
            usize::try_from(rd_u64(prefix, HEADER_NOTES_OFF)?).ok()?,
            usize::try_from(rd_u64(prefix, HEADER_NOTES_LEN)?).ok()?,
        ))
    }

    /// The check of `notes`, the whole notes blob as it now stands. Every
    /// write to a note field writes this after it: a cache whose notes do
    /// not match it proves nothing.
    pub fn notes_check_patch(notes: &[u8]) -> CacheHeaderPatch<4> {
        CacheHeaderPatch::new(HEADER_NOTES_CHECK, blob_check(notes).to_le_bytes())
    }
}

/// Write the notes check of `data`, a whole cache image with its notes in
/// place.
pub fn seal_notes(data: &mut [u8]) -> Option<()> {
    let (offset, len) = CacheHeader::notes_span(data)?;
    let patch = CacheHeader::notes_check_patch(data.get(offset..offset.checked_add(len)?)?);
    data.get_mut(patch.offset()..patch.offset() + 4)?
        .copy_from_slice(patch.bytes());
    Some(())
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
    pub stamp: u32,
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
    wire_offset: usize,
    record: CacheEntryRecord,
}

const _: [(); std::mem::size_of::<(usize, CacheEntryRecord)>()] =
    [(); std::mem::size_of::<DecodedCacheEntry>()];

impl CacheEntryRecord {
    fn decode_at(data: &[u8], index: usize) -> Option<DecodedCacheEntry> {
        let offset = entry_offset(index)?;
        let entry = data.get(offset..offset.checked_add(ENTRY_LEN)?)?;
        Some(DecodedCacheEntry {
            wire_offset: offset,
            record: Self {
                path_offset: usize::try_from(rd_u64(entry, ENTRY_PATH_OFF)?).ok()?,
                path_len: rd_u32(entry, ENTRY_PATH_LEN)? as usize,
                size: rd_u64(entry, ENTRY_SIZE)?,
                mtime_ns: rd_u64(entry, ENTRY_MTIME)?,
                stamp: rd_u32(entry, ENTRY_STAMP)?,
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
        put_u32(entry, ENTRY_STAMP, self.stamp);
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

    /// An entry's patch-blob checksum field, from its mtime field.
    pub fn patch_check_field_offset(mtime_field_offset: usize) -> usize {
        mtime_field_offset - ENTRY_MTIME + ENTRY_PATCH_CHECK
    }

    /// Checksum entry `index`'s regions of `data`, a whole cache image with
    /// its keys and every region written, into the entry's check fields.
    pub fn seal_at(data: &mut [u8], index: usize) -> Option<()> {
        let DecodedCacheEntry {
            wire_offset,
            record,
        } = Self::decode_at(data, index)?;
        let region = |offset: usize, len: usize| data.get(offset..offset.checked_add(len)?);
        let keys = data.get(HEADER_LEN..ENTRIES_OFFSET)?;
        let tables = table_check(
            keys,
            [
                region(
                    record.metadata_offset,
                    record.metadata_count.checked_mul(size_of::<GsymMeta>())?,
                )?,
                region(
                    record.signature_offset,
                    record.signature_count.checked_mul(size_of::<GsymMeta>())?,
                )?,
                region(
                    record.section_lengths_offset,
                    record.section_lengths_count.checked_mul(size_of::<u32>())?,
                )?,
                region(record.gc_precompute_offset, record.gc_precompute_len)?,
                region(record.merge_scan_offset, record.merge_scan_len)?,
            ],
        );
        let patch = blob_check(region(record.patch_offset, record.patch_len)?);
        let entry = data.get_mut(wire_offset..wire_offset.checked_add(ENTRY_LEN)?)?;
        put_u32(entry, ENTRY_TABLE_CHECK, tables);
        put_u32(entry, ENTRY_PATCH_CHECK, patch);
        Some(())
    }

    /// An entry's stamp field, from its mtime field.
    pub fn stamp_field_offset(mtime_field_offset: usize) -> usize {
        mtime_field_offset - ENTRY_MTIME + ENTRY_STAMP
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

/// Identity of a whole regular input file, as the load path saw it.
#[derive(Clone, Copy)]
pub struct Key<'link> {
    pub path: &'link str,
    pub mtime_ns: u64,
    pub stamp: u32,
}

pub struct EntryView<'link> {
    /// Checksums written with the entry (see `CacheEntryRecord::seal_at`):
    /// a cache damaged on disk must be ignored, not trusted.
    pub table_check: u32,
    pub patch_check: u32,
    pub size: u64,
    pub mtime_ns: u64,
    pub stamp: u32,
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
    pub generation: [u8; 16],
    pub index: FxHashMap<&'link [u8], EntryView<'link>>,
    /// The NH key material: cached confirm hashes are functions of it.
    pub keys: &'link [u8],
    /// Null-link header state from the previous link (see module docs).
    pub args_hash: u64,
    pub rename_args_hash: u64,
    pub out_size: u64,
    pub out_mtime_ns: u64,
    pub out_ino: u64,
    pub out_dev: u64,
    pub out_ctime_ns: u64,
    pub out_digest: Option<OutputDigest>,
    pub notes: &'link [u8],
    /// Absolute file offset of `notes`, for in-place field repairs.
    pub notes_off: usize,
    /// Base address of the cache mapping, for slice -> file-offset math.
    pub base: usize,
    /// The mapped file's identity. In-place updates write only to this file:
    /// another link may have renamed a new cache over the path since.
    pub file: MetadataIdentity,
    pub bid_off: u64,
    pub bid_len: u32,
    pub bid_kind: u8,
    pub incremental: bool,
    pub recent_relink: bool,
    pub size_relocations: bool,
}

impl Loaded<'_> {
    /// The output identity this cache recorded.
    pub fn output(&self) -> CacheOutputIdentity {
        CacheOutputIdentity {
            size: self.out_size,
            mtime_ns: self.out_mtime_ns,
            inode: self.out_ino,
            device: self.out_dev,
            ctime_ns: self.out_ctime_ns,
            digest: self.out_digest,
        }
    }
}

impl EntryView<'_> {
    /// Whether the entry's derived tables are as written.
    pub fn tables_intact(&self, keys: &[u8]) -> bool {
        let as_bytes = bytemuck::cast_slice::<GsymMeta, u8>;
        self.table_check
            == table_check(
                keys,
                [
                    as_bytes(self.meta),
                    as_bytes(self.sig),
                    bytemuck::cast_slice(self.seclens),
                    self.gcpre,
                    self.mergescan,
                ],
            )
    }

    /// Whether the entry's patch blob is as last written.
    pub fn patch_intact(&self) -> bool {
        self.patch_check == blob_check(self.patch)
    }
}

/// One merge section's scan result, recorded for the cache rewrite. The
/// byte slices are Pod casts of the arena (or cache-mmap) tables.
#[derive(Clone, Copy)]
pub struct MergeScanSec<'link> {
    pub shndx: SectionId,
    pub nfrags: u32,
    pub offsets: &'link [u8],
    pub frags: &'link [u8],
    /// The fragment records carry their second hash.
    pub hashed2: bool,
}

/// Identity of the running bald binary: size and mtime of /proc/self/exe,
/// mixed. The same stat-based standard the cache already applies to input
/// files. 0 when unavailable, which simply never matches a stored id.
fn exe_identity() -> u64 {
    static ID: OnceLock<u64> = OnceLock::new();
    *ID.get_or_init(|| {
        // `current_exe`, not /proc/self/exe, which macOS lacks.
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

pub fn load<'link>(storage: &'link LinkStorage, path: &Path) -> Option<Loaded<'link>> {
    let file = std::fs::File::open(path).ok()?;
    // SAFETY: standard mmap caveat; a concurrently rewritten cache is
    // replaced by rename, so an open mapping stays consistent.
    let mmap = unsafe { memmap2::Mmap::map(&file) }.ok()?;
    let metadata = file.metadata().ok()?;
    #[cfg(unix)]
    let identity = metadata_identity(&metadata);
    #[cfg(windows)]
    let identity = file_identity(&file, &metadata)?;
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
    // Damaged notes would prove a link against fewer inputs than it read:
    // without them nothing null-links or patches.
    let notes = if rd_u32(data, HEADER_NOTES_CHECK)? == blob_check(notes) {
        notes
    } else {
        &[]
    };
    // An aligned, in-bounds region of the cache, or None to reject it.
    let span = |offset: usize, len: usize, align: usize| -> Option<&'link [u8]> {
        if !offset.is_multiple_of(align) {
            return None;
        }
        data.get(offset..offset.checked_add(len)?)
    };
    let mut index = FxHashMap::default();
    index.reserve(count);
    for i in 0..count {
        let DecodedCacheEntry {
            wire_offset: entry_off,
            record: entry,
        } = CacheEntryRecord::decode_at(data, i)?;
        let (path_off, path_len) = (entry.path_offset, entry.path_len);
        let path = span(path_off, path_len, 1)?;
        let meta_len = entry.metadata_count.checked_mul(size_of::<GsymMeta>())?;
        let meta = span(entry.metadata_offset, meta_len, align_of::<GsymMeta>())?;
        let sig_len = entry.signature_count.checked_mul(size_of::<GsymMeta>())?;
        let sig = span(entry.signature_offset, sig_len, align_of::<GsymMeta>())?;
        let seclens_len = entry.section_lengths_count.checked_mul(size_of::<u32>())?;
        let seclens = span(
            entry.section_lengths_offset,
            seclens_len,
            align_of::<SectionNameLength>(),
        )?;
        let gcpre = span(entry.gc_precompute_offset, entry.gc_precompute_len, 8)?;
        let mergescan = span(entry.merge_scan_offset, entry.merge_scan_len, 8)?;
        let patch = span(entry.patch_offset, entry.patch_len, 8)?;
        index.insert(
            path,
            EntryView {
                table_check: rd_u32(data, entry_off + ENTRY_TABLE_CHECK)?,
                patch_check: rd_u32(data, entry_off + ENTRY_PATCH_CHECK)?,
                size: entry.size,
                mtime_ns: entry.mtime_ns,
                stamp: entry.stamp,
                nsyms: entry.symbol_count,
                first_global: entry.first_global,
                strtab_len: entry.string_table_len,
                symtab_hash: entry.symbol_table_hash,
                meta: bytemuck::cast_slice(meta),
                sig: bytemuck::cast_slice(sig),
                seclens: bytemuck::cast_slice(seclens),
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
        generation: header.generation,
        file: identity,
        index,
        keys: data.get(HEADER_LEN..ENTRIES_OFFSET)?,
        args_hash: header.args_hash,
        rename_args_hash: header.rename_args_hash,
        out_size: header.output.size,
        out_mtime_ns: header.output.mtime_ns,
        out_ino: header.output.inode,
        out_dev: header.output.device,
        out_ctime_ns: header.output.ctime_ns,
        out_digest: header.output.digest,
        notes,
        notes_off,
        base: data.as_ptr() as usize,
        bid_off: header.build_id_offset,
        bid_len: header.build_id_len,
        bid_kind: header.build_id_kind,
        incremental: header.incremental,
        recent_relink: header.recent_relink,
        size_relocations: header.size_relocations,
    })
}

#[cfg(test)]
mod wire_format_tests {
    use super::*;
    use bald_cache_gc_codec::GcPreParts;
    use bald_input_name::NameHashContext;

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

    #[test]
    fn header_and_entry_codec_preserve_the_existing_wire_layout() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let data_offset = CacheHeader::data_offset(1).unwrap();
        let mut data = vec![0u8; data_offset + 64];
        let header = CacheHeader {
            generation: [0x19; 16],
            entry_count: 1,
            args_hash: 0x11,
            rename_args_hash: 0x22,
            output: CacheOutputIdentity {
                size: 0x33,
                mtime_ns: 0x44,
                inode: 0x55,
                device: 0x66,
                ctime_ns: 0x77,
                digest: Some(OutputDigest::new(Some(0x88), [0x99; OUTPUT_DIGEST_LEN])),
            },
            notes_offset: data_offset,
            notes_len: 64,
            build_id_offset: 0x77,
            build_id_len: 20,
            build_id_kind: 1,
            incremental: true,
            recent_relink: false,
            size_relocations: true,
        };
        header.encode_into(keys, &mut data);
        let entry = CacheEntryRecord {
            path_offset: data_offset,
            path_len: 9,
            size: 101,
            mtime_ns: 202,
            stamp: 212,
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
        assert_eq!(rd_u64(&data, HEADER_OUT_SIZE), Some(header.output.size));
        assert_eq!(
            rd_u64(&data, HEADER_OUT_CTIME),
            Some(header.output.ctime_ns)
        );
        assert_eq!(rd_u64(&data, entry_offset + 24), Some(entry.mtime_ns));

        let patch = CacheHeader::output_times_patch(909, 919);
        data[patch.offset()..patch.offset() + patch.bytes().len()].copy_from_slice(patch.bytes());
        let output = CacheHeader::decode(&data).unwrap().output;
        assert_eq!((output.mtime_ns, output.ctime_ns), (909, 919));
    }
}
