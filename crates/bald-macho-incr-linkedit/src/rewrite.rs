//! dyld validates stream and symbol-table order. Rebuild LINKEDIT in
//! standard order; the overlay still writes and hashes only changed pages.
use crate::linkedit::Tail;
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_linkedit::{LinkeditLayout, LinkeditPayload};
use std::path::Path;

pub(crate) fn rebuild(
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    payload: &LinkeditPayload<'_>,
    counts: [u32; 3],
) -> Result<Tail, String> {
    let start = image.segment("__LINKEDIT").ok_or("no __LINKEDIT")?.fileoff;
    let layout = LinkeditLayout::new(start, payload, Path::new("a.out"), false)
        .map_err(|error| error.to_string())?;
    let code_limit = layout.file_end.next_multiple_of(16);
    let mut pieces = layout.pieces(payload);
    pieces.sort_by_key(|&(offset, _)| offset);
    let mut cursor = start;
    for (offset, bytes) in pieces {
        if bytes.is_empty() {
            continue;
        }
        let at = offset as u64;
        overlay
            .zero(cursor, at - cursor)
            .ok_or("cannot zero LINKEDIT")?;
        overlay.write(at, bytes).ok_or("cannot write LINKEDIT")?;
        cursor = at + bytes.len() as u64;
    }
    overlay
        .zero(cursor, code_limit - cursor)
        .ok_or("cannot pad LINKEDIT")?;
    let mut head = |at: usize, value: u32| {
        overlay
            .write(at as u64, &value.to_le_bytes())
            .ok_or("cannot write load command")
    };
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
        (
            image.function_starts,
            layout.function_starts,
            payload.function_starts.len(),
        ),
        (
            image.data_in_code,
            layout.data_in_code,
            payload.data_in_code.len(),
        ),
    ] {
        if data.command != 0 {
            head(data.command + 8, offset)?;
            head(data.command + 12, size as u32)?;
        }
    }
    let sym = image.symtab.command;
    for (field, value) in [
        (8, layout.symtab),
        (12, (payload.symtab.len() / 16) as u32),
        (16, layout.strtab),
        (20, layout.strtab_size),
    ] {
        head(sym + field, value)?;
    }
    let [locals, defined, undefined] = counts;
    for (field, value) in [
        (12, locals),
        (16, locals),
        (20, defined),
        (24, locals + defined),
        (28, undefined),
        (56, layout.indirect),
    ] {
        head(image.dysymtab.command + field, value)?;
    }
    Ok(Tail {
        code_limit,
        strings_used: payload.strtab.len() as u64,
    })
}
