//! Ad-hoc Mach-O code signing. The arm64 kernel refuses to run an unsigned
//! binary, so we embed a minimal `LC_CODE_SIGNATURE`: a SuperBlob wrapping one
//! CodeDirectory that hashes every page of the file up to the signature.
//!
//! No CMS / identity is involved (`CS_ADHOC`): the CodeDirectory's own hash is
//! the code's identity. All fields in this format are big-endian.

use bald_macho::{
    CODEDIRECTORY_VERSION, CS_ADHOC, CS_EXECSEG_MAIN_BINARY, CS_HASHTYPE_SHA256, CS_LINKER_SIGNED,
    CS_PAGE_SIZE_LOG2, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
};
use bald_sha256::sha256;
use rayon::prelude::*;

/// Fixed CodeDirectory header size for version 0x20400.
const CD_HEADER: usize = 88;
const SUPERBLOB_HEADER: usize = 12; // magic + length + count
const BLOB_INDEX: usize = 8; // type + offset

/// Number of 4 KiB code pages covering `code_limit` bytes.
pub fn n_code_slots(code_limit: u64) -> usize {
    code_limit.div_ceil(1 << CS_PAGE_SIZE_LOG2) as usize
}

/// Byte size of the whole embedded signature for a given identifier and code
/// page count (nSpecialSlots = 0).
pub fn signature_size(ident: &str, n_slots: usize) -> usize {
    let cd_len = CD_HEADER + ident.len() + 1 + n_slots * 32;
    SUPERBLOB_HEADER + BLOB_INDEX + cd_len
}

/// Build the embedded signature blob. `file` is the output up to `code_limit`
/// (its bytes are hashed by page). `exec_base`/`exec_limit` describe the
/// executable segment; `main_binary` sets CS_EXECSEG_MAIN_BINARY.
pub fn build(
    ident: &str,
    file: &[u8],
    code_limit: u64,
    exec_base: u64,
    exec_limit: u64,
    main_binary: bool,
) -> Vec<u8> {
    let n_slots = n_code_slots(code_limit);
    let cd_len = CD_HEADER + ident.len() + 1 + n_slots * 32;

    // --- CodeDirectory (big-endian). ---
    let mut cd = Vec::with_capacity(cd_len);
    let ident_off = CD_HEADER as u32;
    let hash_off = ident_off + ident.len() as u32 + 1; // no special slots
    let flags = CS_ADHOC | CS_LINKER_SIGNED;
    let exec_flags = if main_binary {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };

    cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd.extend_from_slice(&(cd_len as u32).to_be_bytes());
    cd.extend_from_slice(&CODEDIRECTORY_VERSION.to_be_bytes());
    cd.extend_from_slice(&flags.to_be_bytes());
    cd.extend_from_slice(&hash_off.to_be_bytes());
    cd.extend_from_slice(&ident_off.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
    cd.extend_from_slice(&(n_slots as u32).to_be_bytes());
    cd.extend_from_slice(&(code_limit as u32).to_be_bytes());
    cd.push(32); // hashSize (SHA-256)
    cd.push(CS_HASHTYPE_SHA256);
    cd.push(0); // platform
    cd.push(CS_PAGE_SIZE_LOG2);
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare2
    cd.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // teamOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare3
    cd.extend_from_slice(&0u64.to_be_bytes()); // codeLimit64
    cd.extend_from_slice(&exec_base.to_be_bytes());
    cd.extend_from_slice(&exec_limit.to_be_bytes());
    cd.extend_from_slice(&exec_flags.to_be_bytes());
    // Identifier string.
    cd.extend_from_slice(ident.as_bytes());
    cd.push(0);
    // Per-page code hashes. The pages are independent and hashing dominates a
    // Mach-O link, so compute them in parallel, then append in slot order.
    let page = 1usize << CS_PAGE_SIZE_LOG2;
    let hashes: Vec<[u8; 32]> = (0..n_slots)
        .into_par_iter()
        .map(|i| {
            let start = i * page;
            let end = ((i + 1) * page).min(code_limit as usize);
            sha256(&file[start..end])
        })
        .collect();
    for h in &hashes {
        cd.extend_from_slice(h);
    }
    debug_assert_eq!(cd.len(), cd_len);

    // --- SuperBlob wrapping the CodeDirectory. ---
    let total = SUPERBLOB_HEADER + BLOB_INDEX + cd_len;
    let mut sb = Vec::with_capacity(total);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total as u32).to_be_bytes());
    sb.extend_from_slice(&1u32.to_be_bytes()); // one blob
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&((SUPERBLOB_HEADER + BLOB_INDEX) as u32).to_be_bytes());
    sb.extend_from_slice(&cd);
    debug_assert_eq!(sb.len(), total);
    sb
}
