//! Discard named sections before their definitions enter archive resolution.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_LNK_REMOVE, IMAGE_SYM_CLASS_EXTERNAL};

pub fn rewrite(data: &[u8], names: &[String]) -> Option<Vec<u8>> {
    if names.is_empty() {
        return None;
    }
    let object = CoffObject::parse("<discard-section>", data).ok()?;
    let dropped: Vec<_> = (0..object.sections.len())
        .map(|index| {
            names
                .iter()
                .any(|name| name.as_bytes() == object.section_name_at(index))
        })
        .collect();
    if !dropped.iter().any(|&drop| drop) {
        return None;
    }
    let big = data.get(..4)? == [0, 0, 255, 255];
    let header = if big {
        56
    } else {
        20 + usize::from(object.header.size_of_optional_header)
    };
    let size = if big { 20 } else { 18 };
    let mut out = data.to_vec();
    for (index, &drop) in dropped.iter().enumerate() {
        if drop {
            let at = header + index * 40 + 36;
            let flags = object.sections[index].characteristics | IMAGE_SCN_LNK_REMOVE;
            out.get_mut(at..at + 4)?
                .copy_from_slice(&flags.to_le_bytes());
        }
    }
    for (index, symbol) in object.symbols.iter().enumerate() {
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && symbol.section_number > 0
            && dropped.get(symbol.section_number as usize - 1) == Some(&true)
        {
            let at = object.header.pointer_to_symbol_table as usize + index * size;
            out.get_mut(at + 8..at + 12)?.fill(0);
            out.get_mut(at + 12..at + if big { 16 } else { 14 })?
                .fill(0);
        }
    }
    Some(out)
}
