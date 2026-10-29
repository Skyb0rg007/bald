//! Ad-hoc Mach-O code signing. The arm64 kernel refuses to run an unsigned
//! binary, so we embed a minimal `LC_CODE_SIGNATURE`: a SuperBlob wrapping one
//! CodeDirectory that hashes every page of the file up to the signature.
//!
//! No CMS / identity is involved (`CS_ADHOC`): the CodeDirectory's own hash is
//! the code's identity. All fields in this format are big-endian.

pub mod pages;

use anyhow::{Context, Result, bail};
use bald_error::implementation::integer_context as int_context;
use bald_macho_types::{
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
pub fn n_code_slots(code_limit: u64) -> Result<usize> {
    usize::try_from(code_limit.div_ceil(1 << CS_PAGE_SIZE_LOG2))
        .map_err(|e| int_context(e, "Mach-O code-slot count exceeds usize"))
}

/// Byte size of the whole embedded signature for a given identifier and code
/// page count (nSpecialSlots = 0).
pub fn signature_size(ident: &str, n_slots: usize) -> Result<usize> {
    if ident.as_bytes().contains(&0) {
        bail!("Mach-O code-signature identifier contains a NUL byte");
    }
    let cd_len = CD_HEADER
        .checked_add(ident.len())
        .and_then(|len| len.checked_add(1))
        .and_then(|len| {
            n_slots
                .checked_mul(32)
                .and_then(|hashes| len.checked_add(hashes))
        })
        .context("Mach-O CodeDirectory size overflows usize")?;
    u32::try_from(cd_len).map_err(|e| int_context(e, "Mach-O CodeDirectory exceeds 4 GiB"))?;
    u32::try_from(n_slots).map_err(|e| int_context(e, "Mach-O code-slot count exceeds u32"))?;
    let total = SUPERBLOB_HEADER
        .checked_add(BLOB_INDEX)
        .and_then(|header| header.checked_add(cd_len))
        .context("Mach-O embedded-signature size overflows usize")?;
    u32::try_from(total).map_err(|e| int_context(e, "Mach-O embedded signature exceeds 4 GiB"))?;
    Ok(total)
}

// SHA-256 of a complete 4 KiB zero page. Alignment padding can fill many
// identical code-signature slots; verify this constant with the general hash.
const ZERO_PAGE_HASH: [u8; 32] = [
    0xad, 0x7f, 0xac, 0xb2, 0x58, 0x6f, 0xc6, 0xe9, 0x66, 0xc0, 0x04, 0xd7, 0xd1, 0xd1, 0x6b, 0x02,
    0x4f, 0x58, 0x05, 0xff, 0x7c, 0xb4, 0x7c, 0x7a, 0x85, 0xda, 0xbd, 0x8b, 0x48, 0x89, 0x2c, 0xa7,
];

/// Hash a code-signature page, reusing the digest of full zero padding pages.
/// Partial pages still hash exactly their actual length.
pub fn code_page_hash(bytes: &[u8]) -> [u8; 32] {
    if bytes.len() == 4096 {
        let words = bytes.as_chunks::<8>().0;
        // Reject ordinary data pages before scanning padding.
        if words[0] == [0; 8]
            && words[256] == [0; 8]
            && words[511] == [0; 8]
            && words.iter().all(|word| *word == [0; 8])
        {
            return ZERO_PAGE_HASH;
        }
    }
    sha256(bytes)
}

/// SHA-256 of each code-signature page of `file`, in slot order. The pages
/// are independent, so they are hashed in parallel.
pub fn page_hashes(file: &[u8]) -> Vec<[u8; 32]> {
    let page = 1usize << CS_PAGE_SIZE_LOG2;
    file.par_chunks(page).map(code_page_hash).collect()
}

/// Rehash the pages overlapping `range` after an in-place edit of `file`.
pub fn rehash_pages(file: &[u8], hashes: &mut [[u8; 32]], range: std::ops::Range<usize>) {
    let page = 1usize << CS_PAGE_SIZE_LOG2;
    for index in range.start / page..range.end.div_ceil(page) {
        let end = ((index + 1) * page).min(file.len());
        hashes[index] = code_page_hash(&file[index * page..end]);
    }
}

/// Build the embedded signature blob. `file` is the output up to `code_limit`
/// (its bytes are hashed by page). `exec_base`/`exec_limit` describe the
/// executable segment; `main_binary` sets CS_EXECSEG_MAIN_BINARY.
#[cfg(test)]
fn build(
    ident: &str,
    file: &[u8],
    code_limit: u64,
    exec_base: u64,
    exec_limit: u64,
    main_binary: bool,
) -> Result<Vec<u8>> {
    let limit = usize::try_from(code_limit)
        .map_err(|e| int_context(e, "Mach-O CodeDirectory code limit exceeds usize"))?
        .min(file.len());
    build_with_hashes(
        ident,
        file.len(),
        code_limit,
        exec_base,
        exec_limit,
        main_binary,
        &page_hashes(&file[..limit]),
    )
}

/// `build`, with `hashes` the `page_hashes` of `file` up to `code_limit`.
pub fn build_with_hashes(
    ident: &str,
    file_len: usize,
    code_limit: u64,
    exec_base: u64,
    exec_limit: u64,
    main_binary: bool,
    hashes: &[[u8; 32]],
) -> Result<Vec<u8>> {
    let code_limit_u32 = u32::try_from(code_limit)
        .map_err(|e| int_context(e, "Mach-O CodeDirectory code limit exceeds 4 GiB"))?;
    let code_limit = usize::try_from(code_limit)
        .map_err(|e| int_context(e, "Mach-O CodeDirectory code limit exceeds usize"))?;
    if code_limit > file_len {
        bail!("Mach-O CodeDirectory code limit {code_limit} exceeds the {file_len}-byte image");
    }
    let n_slots = n_code_slots(code_limit_u32.into())?;
    let total = signature_size(ident, n_slots)?;
    let cd_len = total - SUPERBLOB_HEADER - BLOB_INDEX;

    // Build the CodeDirectory directly after the outer header reservation.
    // Its offsets remain relative to the CodeDirectory, not the SuperBlob.
    let mut out = Vec::with_capacity(total);
    out.resize(SUPERBLOB_HEADER + BLOB_INDEX, 0);
    let ident_off = u32::try_from(CD_HEADER).expect("fixed CodeDirectory header fits u32");
    let hash_off = ident_off
        .checked_add(
            u32::try_from(ident.len())
                .map_err(|e| int_context(e, "Mach-O signature identifier exceeds u32"))?,
        )
        .and_then(|offset| offset.checked_add(1))
        .context("Mach-O CodeDirectory hash offset exceeds u32")?; // no special slots
    let cd_len_u32 =
        u32::try_from(cd_len).map_err(|e| int_context(e, "Mach-O CodeDirectory exceeds u32"))?;
    let n_slots_u32 =
        u32::try_from(n_slots).map_err(|e| int_context(e, "Mach-O code-slot count exceeds u32"))?;
    let flags = CS_ADHOC | CS_LINKER_SIGNED;
    let exec_flags = if main_binary {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };

    out.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    out.extend_from_slice(&cd_len_u32.to_be_bytes());
    out.extend_from_slice(&CODEDIRECTORY_VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&hash_off.to_be_bytes());
    out.extend_from_slice(&ident_off.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
    out.extend_from_slice(&n_slots_u32.to_be_bytes());
    out.extend_from_slice(&code_limit_u32.to_be_bytes());
    out.push(32); // hashSize (SHA-256)
    out.push(CS_HASHTYPE_SHA256);
    out.push(0); // platform
    out.push(CS_PAGE_SIZE_LOG2);
    out.extend_from_slice(&0u32.to_be_bytes()); // spare2
    out.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset
    out.extend_from_slice(&0u32.to_be_bytes()); // teamOffset
    out.extend_from_slice(&0u32.to_be_bytes()); // spare3
    out.extend_from_slice(&0u64.to_be_bytes()); // codeLimit64
    out.extend_from_slice(&exec_base.to_be_bytes());
    out.extend_from_slice(&exec_limit.to_be_bytes());
    out.extend_from_slice(&exec_flags.to_be_bytes());
    // Identifier string.
    out.extend_from_slice(ident.as_bytes());
    out.push(0);
    if hashes.len() != n_slots {
        bail!(
            "Mach-O CodeDirectory has {n_slots} code slots, but {} page hashes",
            hashes.len()
        );
    }
    out.extend_from_slice(hashes.as_flattened());
    debug_assert_eq!(out.len(), total);

    // Seal the outer SuperBlob header without copying the CodeDirectory.
    out[..4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    out[4..8].copy_from_slice(
        &u32::try_from(total)
            .map_err(|e| int_context(e, "Mach-O embedded signature exceeds u32"))?
            .to_be_bytes(),
    );
    out[8..12].copy_from_slice(&1u32.to_be_bytes()); // one blob
    out[12..16].copy_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    out[16..20].copy_from_slice(
        &u32::try_from(SUPERBLOB_HEADER + BLOB_INDEX)
            .expect("fixed SuperBlob headers fit u32")
            .to_be_bytes(),
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_page_hash_matches_sha256_and_checks_every_byte() {
        let mut page = vec![0; 4096];
        assert_eq!(code_page_hash(&page), sha256(&page));
        for index in [0, 7, 8, 1023, 2048, 3000, 4088, 4095] {
            page[index] = 1;
            assert_eq!(code_page_hash(&page), sha256(&page), "byte {index}");
            page[index] = 0;
        }
        for size in [0, 1, 4095, 4097, 8192] {
            let bytes = vec![0; size];
            assert_eq!(code_page_hash(&bytes), sha256(&bytes), "length {size}");
        }
    }

    #[test]
    fn rejects_code_limit_beyond_image() {
        let error = build("a.out", &[0; 8], 9, 0, 8, true).unwrap_err();
        assert!(error.to_string().contains("exceeds the 8-byte image"));
    }

    #[test]
    fn rejects_code_limit_beyond_format() {
        let error = build("a.out", &[], u64::from(u32::MAX) + 1, 0, 0, true).unwrap_err();
        assert!(error.to_string().contains("code limit exceeds 4 GiB"));
    }

    #[test]
    fn rejects_nul_in_identifier() {
        let error = signature_size("bad\0name", 1).unwrap_err();
        assert!(error.to_string().contains("contains a NUL byte"));
    }

    #[test]
    fn rejects_overflowing_slot_storage() {
        let error = signature_size("a.out", usize::MAX).unwrap_err();
        assert!(error.to_string().contains("overflows usize"));
    }

    #[test]
    fn builds_expected_number_of_hashes() {
        let file = vec![0xa5; 4097];
        let signature = build("a.out", &file, 4097, 0, 4097, true).unwrap();
        assert_eq!(signature.len(), signature_size("a.out", 2).unwrap());
    }
}
