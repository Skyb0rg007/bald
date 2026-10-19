//! Re-sign a patched image: page hashes reused where nothing changed,
//! the UUID derived from them as a full link derives it, and the whole
//! signature rebuilt for the new code limit.

use crate::linkedit::Tail;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::{Overlay, PAGE};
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
    let blob = OutputImage::read_at(
        file,
        u64::from(image.signature.offset),
        image.signature.size as usize,
    )?;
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
    let hashes = directory
        .get(hashes_at..hashes_at + slots * 32)?
        .as_chunks::<32>()
        .0
        .to_vec();
    Some(OldSignature {
        identifier: String::from_utf8_lossy(identifier).into_owned(),
        exec_base: u64_be(directory, 64)?,
        exec_limit: u64_be(directory, 72)?,
        main_binary: u64_be(directory, 80)? & 1 != 0,
        hashes,
    })
}

/// The new signature, with the commands that locate it and the image's new
/// UUID already written to `overlay`.
pub fn sign(
    file: &File,
    image: &OutputImage,
    overlay: &mut Overlay<'_>,
    tail: &Tail,
) -> Result<Vec<u8>, String> {
    let old = old_signature(file, image).ok_or("the image's signature is not one bald wrote")?;
    let code_limit = tail.code_limit;
    let slots = code_limit.div_ceil(PAGE) as usize;
    let size = bald_macho_sign::signature_size(&old.identifier, slots)
        .map_err(|error| error.to_string())?;
    let end = code_limit + size as u64;
    // The commands first: they are on the pages the hashes cover.
    let write = |overlay: &mut Overlay<'_>, at: usize, bytes: &[u8]| -> Result<(), String> {
        overlay
            .write(at as u64, bytes)
            .ok_or_else(|| "a load command cannot be written".into())
    };
    write(
        overlay,
        image.signature.command + 8,
        &(code_limit as u32).to_le_bytes(),
    )?;
    write(
        overlay,
        image.signature.command + 12,
        &(size as u32).to_le_bytes(),
    )?;
    let linkedit = image
        .segment("__LINKEDIT")
        .ok_or("the image has no __LINKEDIT")?;
    let filesize = end - linkedit.fileoff;
    write(
        overlay,
        linkedit.command + 32,
        &filesize.next_multiple_of(image.arch.page()).to_le_bytes(),
    )?;
    write(overlay, linkedit.command + 48, &filesize.to_le_bytes())?;

    // Page hashes with the UUID zero, from which the UUID derives.
    let uuid_page = image.uuid_field as u64 / PAGE;
    if (image.uuid_field as u64 + 16).div_ceil(PAGE) - 1 != uuid_page {
        return Err("the UUID straddles a page".into());
    }
    overlay
        .write(image.uuid_field as u64, &[0; 16])
        .ok_or("the UUID cannot be written")?;
    let page_bytes = |overlay: &mut Overlay<'_>, index: u64| -> Option<Vec<u8>> {
        let start = index * PAGE;
        overlay.read(start, (code_limit - start).min(PAGE) as usize)
    };
    // A page keeps its old hash if the patch left it as it was and the old
    // signature covered as much of it.
    let touched: std::collections::HashSet<u64> =
        overlay.changed().map(|(index, _)| index).collect();
    let old_limit = u64::from(image.signature.offset);
    let reusable = |index: u64| -> Option<[u8; 32]> {
        let start = index * PAGE;
        let same_extent =
            (old_limit.saturating_sub(start)).min(PAGE) == (code_limit - start).min(PAGE);
        (same_extent && !touched.contains(&index) && index != uuid_page)
            .then(|| old.hashes.get(index as usize).copied())
            .flatten()
    };
    let mut hashes: Vec<Option<[u8; 32]>> = (0..slots as u64).map(reusable).collect();
    // The pages to hash, loaded into the overlay, then hashed where they
    // lie, in parallel.
    let fresh: Vec<usize> = (hashes.iter().enumerate())
        .filter(|(_, hash)| hash.is_none())
        .map(|(index, _)| index)
        .collect();
    for &index in &fresh {
        overlay
            .read(index as u64 * PAGE, 1)
            .ok_or("a page cannot be read")?;
    }
    let fresh: Vec<(usize, [u8; 32])> = {
        use rayon::prelude::*;
        let overlay = &*overlay;
        (fresh.par_iter())
            .map(|&index| {
                let start = index as u64 * PAGE;
                let len = (code_limit - start).min(PAGE) as usize;
                let page = overlay
                    .page_bytes(index as u64)
                    .ok_or("a page cannot be read")?;
                Ok((
                    index,
                    bald_sha256::sha256(page.get(..len).ok_or("a page is short")?),
                ))
            })
            .collect::<Result<_, String>>()?
    };
    for (index, hash) in fresh {
        hashes[index] = Some(hash);
    }
    let mut hashes: Vec<[u8; 32]> = hashes.into_iter().map(Option::unwrap_or_default).collect();
    let uuid = bald_macho_finish_emit::uuid_from_page_hashes(&hashes);
    overlay
        .write(image.uuid_field as u64, &uuid)
        .ok_or("the UUID cannot be written")?;
    hashes[uuid_page as usize] =
        bald_sha256::sha256(&page_bytes(overlay, uuid_page).ok_or("a page cannot be read")?);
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
    Ok(blob)
}
