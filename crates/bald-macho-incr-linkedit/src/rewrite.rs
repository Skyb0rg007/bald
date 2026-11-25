//! dyld validates stream and symbol-table order. Rebuild LINKEDIT in
//! standard order; the overlay still writes and hashes only changed pages.
use crate::linkedit::Tail;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_linkedit::{LinkeditLayout, LinkeditPayload};
use std::path::Path;

/// `strings` are the string table's first bytes, which stay as the image
/// has them, and the names appended after them; and whether the export
/// trie is the image's own, which stays where it is if it can.
pub(crate) fn rebuild(
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    payload: &LinkeditPayload<'_>,
    (kept, appended, same_exports): (usize, &[u8], bool),
    counts: [u32; 3],
) -> Result<Tail, String> {
    let start = image.segment("__LINKEDIT").ok_or("no __LINKEDIT")?.fileoff;
    // Fixups, exports and function starts keep the room the image gave
    // them (`incremental_room`); bind streams stay exact: they change with
    // imports only, and can end in a name's NUL.
    let room = |bytes: &[u8], old: u32| bald_macho_linkedit::incremental_room(bytes.len(), old as usize);
    let padded = |bytes: &[u8], old: u32| bald_macho_linkedit::pad_with_zeros(bytes.to_vec(), room(bytes, old));
    let old_rebase = image.dyld_info.map_or(0, |info| info.rebase.1);
    let rebase = bald_macho_linkedit::pad_rebase(payload.rebase.to_vec(), room(payload.rebase, old_rebase));
    let old_export = image.dyld_info.map_or((image.exports.offset, image.exports.size), |info| info.export);
    let export = if same_exports { None } else { Some(padded(payload.export, old_export.1)) };
    let chained = padded(payload.chained, image.chained.size);
    let function_starts = padded(payload.function_starts, image.function_starts.size);
    let payload = &LinkeditPayload {
        rebase: &rebase,
        chained: &chained,
        export: export.as_deref().unwrap_or(payload.export),
        function_starts: &function_starts,
        strtab: &[],
        ..*payload
    };
    // The strings stay where they were while the symbols before them fit,
    // else move once with room for more. In place, only the appended names
    // are written; the rest are the image's, as this patch leaves them.
    let strings = kept + appended.len();
    let layout = |strings_at| {
        LinkeditLayout::with_strings(start, payload, Path::new("a.out"), false, (strings_at, strings))
            .map_err(|error| error.to_string())
    };
    let packed = layout(0)?;
    let old = image.symtab.stroff;
    let layout = if packed.strtab <= old {
        layout(old)?
    } else {
        layout(packed.strtab + bald_macho_linkedit::incremental_strings_room(payload.symtab.len()))?
    };
    let in_place = layout.strtab == old;
    let moved;
    let (strtab_at, strtab) = if in_place {
        (layout.strtab as usize + kept, appended)
    } else {
        let mut bytes = overlay.read(u64::from(old), kept).ok_or("the string table cannot be read")?;
        bytes.extend_from_slice(appended);
        moved = bytes;
        (layout.strtab as usize, moved.as_slice())
    };
    let code_limit = if image.signature.command == 0 { layout.file_end } else { layout.file_end.next_multiple_of(16) };
    let mut pieces = layout.pieces(payload);
    pieces[9] = (strtab_at, strtab);
    // What stays as the image has it, unzeroed: the kept strings, and an
    // unchanged trie in place.
    let mut kept_ranges = Vec::new();
    if in_place {
        kept_ranges.push((u64::from(layout.strtab), strtab_at as u64));
    }
    if same_exports && layout.export == old_export.0 {
        kept_ranges.push((u64::from(layout.export), u64::from(layout.export) + payload.export.len() as u64));
        pieces[4].1 = &[];
    }
    let mut pieces: Vec<(u64, &[u8])> = (pieces.into_iter())
        .filter(|(_, bytes)| !bytes.is_empty())
        .map(|(offset, bytes)| (offset as u64, bytes))
        .chain(kept_ranges.iter().map(|&(start, _)| (start, &[][..])))
        .collect();
    pieces.sort_by_key(|&(offset, bytes)| (offset, !bytes.is_empty()));
    let mut cursor = start;
    for (at, bytes) in pieces {
        overlay.zero(cursor, at - cursor).ok_or("cannot zero LINKEDIT")?;
        cursor = match kept_ranges.iter().find(|&&(start, _)| start == at && bytes.is_empty()) {
            Some(&(_, end)) => end,
            None => {
                overlay.write(at, bytes).ok_or("cannot write LINKEDIT")?;
                at + bytes.len() as u64
            }
        };
    }
    overlay.zero(cursor, code_limit - cursor).ok_or("cannot pad LINKEDIT")?;
    let mut head =
        |at: usize, value: u32| overlay.write(at as u64, &value.to_le_bytes()).ok_or("cannot write load command");
    if let Some(info) = image.dyld_info {
        for (field, offset, size) in [
            (8, layout.rebase, payload.rebase.len()),
            (16, layout.bind, payload.bind.len()),
            (24, layout.weak_bind, payload.weak_bind.len()),
            (32, 0, 0),
            (40, layout.export, payload.export.len()),
        ] {
            head(info.command + field, if size == 0 { 0 } else { offset })?;
            head(info.command + field + 4, size as u32)?;
        }
    }
    for (data, offset, size) in [
        (image.chained, layout.chained, payload.chained.len()),
        (image.exports, layout.export, payload.export.len()),
        (image.function_starts, layout.function_starts, payload.function_starts.len()),
        (image.data_in_code, layout.data_in_code, payload.data_in_code.len()),
    ] {
        if data.command != 0 {
            head(data.command + 8, offset)?;
            head(data.command + 12, size as u32)?;
        }
    }
    let sym = image.symtab.command;
    for (field, value) in
        [(8, layout.symtab), (12, (payload.symtab.len() / 16) as u32), (16, layout.strtab), (20, layout.strtab_size)]
    {
        head(sym + field, value)?;
    }
    let [locals, defined, undefined] = counts;
    for (field, value) in
        [(12, locals), (16, locals), (20, defined), (24, locals + defined), (28, undefined), (56, layout.indirect)]
    {
        head(image.dysymtab.command + field, value)?;
    }
    Ok(Tail { code_limit, strings_used: strings as u64 })
}
