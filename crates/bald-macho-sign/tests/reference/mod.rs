// Frozen signature assembly from main 27351f668.
use anyhow::{Context, Result, bail};
use bald_macho_sign::{n_code_slots, signature_size};
use bald_macho_types::{
    CODEDIRECTORY_VERSION, CS_ADHOC, CS_EXECSEG_MAIN_BINARY, CS_HASHTYPE_SHA256, CS_LINKER_SIGNED,
    CS_PAGE_SIZE_LOG2, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
};
const CD_HEADER: usize = 88;
const SUPERBLOB_HEADER: usize = 12;
const BLOB_INDEX: usize = 8;

pub fn build_with_hashes(
    ident: &str,
    file_len: usize,
    code_limit: u64,
    exec_base: u64,
    exec_limit: u64,
    main_binary: bool,
    hashes: &[[u8; 32]],
) -> Result<Vec<u8>> {
    let code_limit_u32 =
        u32::try_from(code_limit).context("Mach-O CodeDirectory code limit exceeds 4 GiB")?;
    let code_limit =
        usize::try_from(code_limit).context("Mach-O CodeDirectory code limit exceeds usize")?;
    if code_limit > file_len {
        bail!("Mach-O CodeDirectory code limit {code_limit} exceeds the {file_len}-byte image");
    }
    let n_slots = n_code_slots(code_limit_u32.into())?;
    let total = signature_size(ident, n_slots)?;
    let cd_len = total - SUPERBLOB_HEADER - BLOB_INDEX;

    // --- CodeDirectory (big-endian). ---
    let mut cd = Vec::with_capacity(cd_len);
    let ident_off = u32::try_from(CD_HEADER).expect("fixed CodeDirectory header fits u32");
    let hash_off = ident_off
        .checked_add(u32::try_from(ident.len()).context("Mach-O signature identifier exceeds u32")?)
        .and_then(|offset| offset.checked_add(1))
        .context("Mach-O CodeDirectory hash offset exceeds u32")?; // no special slots
    let cd_len_u32 = u32::try_from(cd_len).context("Mach-O CodeDirectory exceeds u32")?;
    let n_slots_u32 = u32::try_from(n_slots).context("Mach-O code-slot count exceeds u32")?;
    let flags = CS_ADHOC | CS_LINKER_SIGNED;
    let exec_flags = if main_binary {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };

    cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd.extend_from_slice(&cd_len_u32.to_be_bytes());
    cd.extend_from_slice(&CODEDIRECTORY_VERSION.to_be_bytes());
    cd.extend_from_slice(&flags.to_be_bytes());
    cd.extend_from_slice(&hash_off.to_be_bytes());
    cd.extend_from_slice(&ident_off.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
    cd.extend_from_slice(&n_slots_u32.to_be_bytes());
    cd.extend_from_slice(&code_limit_u32.to_be_bytes());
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
    if hashes.len() != n_slots {
        bail!(
            "Mach-O CodeDirectory has {n_slots} code slots, but {} page hashes",
            hashes.len()
        );
    }
    for h in hashes {
        cd.extend_from_slice(h);
    }
    debug_assert_eq!(cd.len(), cd_len);

    // --- SuperBlob wrapping the CodeDirectory. ---
    let mut sb = Vec::with_capacity(total);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(
        &u32::try_from(total)
            .context("Mach-O embedded signature exceeds u32")?
            .to_be_bytes(),
    );
    sb.extend_from_slice(&1u32.to_be_bytes()); // one blob
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(
        &u32::try_from(SUPERBLOB_HEADER + BLOB_INDEX)
            .expect("fixed SuperBlob headers fit u32")
            .to_be_bytes(),
    );
    sb.extend_from_slice(&cd);
    debug_assert_eq!(sb.len(), total);
    Ok(sb)
}
