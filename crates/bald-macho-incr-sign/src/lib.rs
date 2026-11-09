//! Re-sign a patched image: page hashes reused where nothing changed,
//! the UUID derived from them as a full link derives it, and the whole
//! signature rebuilt for the new code limit.

use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::{Overlay, PAGE};
use bald_macho_incr_linkedit::linkedit::Tail;
use bald_macho_sign::pages::changed_hash_slots;
use std::fs::File;

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_be(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// What the old signature says that a new one must repeat.
struct OldSignature {
    identifier: String,
    exec_base: u64,
    exec_limit: u64,
    main_binary: bool,
    /// Its page hashes.
    hashes: Vec<[u8; 32]>,
}

fn old_signature(file: &File, image: &OutputImage) -> Option<OldSignature> {
    let blob = OutputImage::read_at(file, u64::from(image.signature.offset), image.signature.size as usize)?;
    if u32_be(&blob, 0)? != 0xfade_0cc0 || u32_be(&blob, 12)? != 0 {
        return None;
    }
    let directory = &blob[u32_be(&blob, 16)? as usize..];
    if u32_be(directory, 0)? != 0xfade_0c02 || directory.get(36) != Some(&32) {
        return None;
    }
    let identifier_at = u32_be(directory, 20)? as usize;
    let identifier = directory.get(identifier_at..)?;
    let identifier = &identifier[..identifier.iter().position(|&byte| byte == 0)?];
    let hashes_at = u32_be(directory, 16)? as usize;
    let slots = u32_be(directory, 28)? as usize;
    let hashes = directory.get(hashes_at..hashes_at + slots * 32)?.as_chunks::<32>().0.to_vec();
    Some(OldSignature {
        identifier: String::from_utf8_lossy(identifier).into_owned(),
        exec_base: u64_be(directory, 64)?,
        exec_limit: u64_be(directory, 72)?,
        main_binary: u64_be(directory, 80)? & 1 != 0,
        hashes,
    })
}

/// Signed bytes and full zero pages whose holes preserve the signed image.
pub struct Signed {
    pub bytes: Vec<u8>,
    pub zeros: Vec<(u64, u64)>,
}

/// The new signature, with the commands that locate it and the image's new
/// UUID already written to `overlay`.
pub fn sign(
    file: &File,
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    tail: &Tail,
    cached: &mut Vec<[u8; 32]>,
) -> Result<Signed, String> {
    let unsigned = image.signature.command == 0;
    let old = if unsigned {
        if cached.len() != (image.file_len.div_ceil(PAGE)) as usize {
            return Err("unsigned image page hashes are missing".into());
        }
        OldSignature {
            identifier: String::new(),
            exec_base: 0,
            exec_limit: 0,
            main_binary: false,
            hashes: std::mem::take(cached),
        }
    } else {
        old_signature(file, image).ok_or("the image's signature is not one bald wrote")?
    };
    let code_limit = tail.code_limit;
    let slots = code_limit.div_ceil(PAGE) as usize;
    let size = if unsigned {
        0
    } else {
        bald_macho_sign::signature_size(&old.identifier, slots).map_err(|error| error.to_string())?
    };
    let end = code_limit + size as u64;
    // The commands first: they are on the pages the hashes cover.
    let write = |overlay: &mut Overlay<'_, '_>, at: usize, bytes: &[u8]| -> Result<(), String> {
        overlay.write(at as u64, bytes).ok_or_else(|| "a load command cannot be written".into())
    };
    if !unsigned {
        write(overlay, image.signature.command + 8, &(code_limit as u32).to_le_bytes())?;
        write(overlay, image.signature.command + 12, &(size as u32).to_le_bytes())?;
    }
    let linkedit = image.segment("__LINKEDIT").ok_or("the image has no __LINKEDIT")?;
    let filesize = end - linkedit.fileoff;
    write(overlay, linkedit.command + 32, &filesize.next_multiple_of(image.arch.page()).to_le_bytes())?;
    write(overlay, linkedit.command + 48, &filesize.to_le_bytes())?;

    // Page hashes with the UUID zero, from which the UUID derives.
    let uuid_page = image.uuid_field as u64 / PAGE;
    if (image.uuid_field as u64 + 16).div_ceil(PAGE) - 1 != uuid_page {
        return Err("the UUID straddles a page".into());
    }
    overlay.write(image.uuid_field as u64, &[0; 16]).ok_or("the UUID cannot be written")?;
    let page_bytes = |overlay: &mut Overlay<'_, '_>, index: u64| -> Option<Vec<u8>> {
        let start = index * PAGE;
        overlay.read(start, (code_limit - start).min(PAGE) as usize)
    };
    // A page keeps its old hash if the patch left it as it was and the old
    // signature covered as much of it.
    let old_limit = u64::from(image.signature.offset);
    let mut hashes = old.hashes;
    let fresh = changed_hash_slots(
        old_limit,
        code_limit,
        hashes.len(),
        uuid_page as usize,
        overlay.changed().map(|(index, _)| index as usize),
    );
    hashes.resize(slots, [0; 32]);
    // Changed pages and a shortened/extended final extent get new hashes;
    // all other slots keep the already verified predecessor's hashes.
    for &index in &fresh {
        overlay.read(index as u64 * PAGE, 1).ok_or("a page cannot be read")?;
    }
    let hash_pages = || {
        use rayon::prelude::*;
        let overlay = &*overlay;
        (fresh.par_iter())
            .map(|&index| {
                let start = index as u64 * PAGE;
                let len = (code_limit - start).min(PAGE) as usize;
                let page = overlay.page_bytes(index as u64).ok_or("a page cannot be read")?;
                Ok((index, bald_sha256::sha256(page.get(..len).ok_or("a page is short")?)))
            })
            .collect::<Result<Vec<_>, String>>()
    };
    let fresh = if fresh.len() as u64 * PAGE >= 1 << 20 {
        bald_execution::threads::scope(|scope| scope.spawn(hash_pages).join().expect("page hashing panicked"))
    } else {
        hash_pages()
    }?;
    for (index, hash) in fresh {
        hashes[index] = hash;
    }
    let uuid = bald_macho_finish_emit::uuid_from_page_hashes(&hashes);
    overlay.write(image.uuid_field as u64, &uuid).ok_or("the UUID cannot be written")?;
    hashes[uuid_page as usize] = bald_sha256::sha256(&page_bytes(overlay, uuid_page).ok_or("a page cannot be read")?);
    if unsigned {
        *cached = hashes;
        return Ok(Signed { bytes: Vec::new(), zeros: Vec::new() });
    }
    let blob = bald_macho_sign::build_with_hashes(
        &old.identifier,
        end as usize,
        code_limit,
        old.exec_base,
        old.exec_limit,
        old.main_binary,
        &hashes,
    )
    .map_err(|error| error.to_string())?;
    if blob.len() != size {
        return Err("the new signature is not the size planned".into());
    }
    let zeros =
        if cfg!(target_os = "macos") { bald_macho_sign::pages::zero_ranges(&hashes, code_limit) } else { Vec::new() };
    Ok(Signed { bytes: blob, zeros })
}
