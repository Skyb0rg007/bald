//! Only a dominant, ordinary writable data contribution may defer its digest.
use bald_elf_types::{
    EM_X86_64, ET_REL, R_X86_64_64, SHF_ALLOC, SHF_WRITE, SHT_CREL, SHT_NOBITS, SHT_PROGBITS,
    SHT_REL, SHT_RELA,
};
use bald_elf64_view::Elf64View;
use std::ops::Range;

pub(super) fn body(data: &[u8]) -> Option<Range<usize>> {
    let body = if data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        let mut at = 8;
        let mut names = &[][..];
        let mut found = None;
        let mut headers = Vec::new();
        let mut references = Vec::new();
        for _ in 0..16 {
            if at == data.len() {
                break;
            }
            let header = bald_ar::Header::at(data, at).ok()?;
            let member = header.regular_member(data, &mut names)?;
            if let Some(name) = member.name {
                if name.starts_with(b"__.SYMDEF") {
                    return None;
                }
                headers.push(at);
            } else if header.name_field().starts_with(b"/SYM64/") {
                index_references(member.data, 8, &mut references)?;
            } else if header.name_field().starts_with(b"/ ") {
                index_references(member.data, 4, &mut references)?;
            }
            if let Some(range) = object_body(member.data) {
                if found.is_some() {
                    return None;
                }
                found = Some(
                    member.offset.checked_add(range.start)?
                        ..member.offset.checked_add(range.end)?,
                );
            }
            at = member.next;
        }
        if at != data.len() || references.iter().any(|r| !headers.contains(r)) {
            return None;
        }
        found?
    } else {
        object_body(data)?
    };
    (body.len() > crate::MIN_COPY_BYTES
        && body.start + data.len() - body.end <= 64 << 10
        && data.len() - body.end >= 64)
        .then_some(body)
}

fn object_body(data: &[u8]) -> Option<Range<usize>> {
    let view = Elf64View::parse(data).ok()?;
    if view.object_type() != ET_REL || view.machine() != EM_X86_64 || view.section_count() > 64 {
        return None;
    }
    let mut found = None;
    for (index, section) in view.sections().enumerate() {
        let name = view.section_name(section)?;
        if name.starts_with(b".gnu.lto_") || matches!(name, b".llvmbc" | b".llvm.lto") {
            return None;
        }
        if section.section_type() == SHT_PROGBITS
            && section.flags() == (SHF_ALLOC | SHF_WRITE)
            && (name == b".data" || name.starts_with(b".data."))
            && section.size() >= crate::MIN_COPY_BYTES as u64
        {
            if found.is_some() {
                return None;
            }
            found = Some((index, section.file_range(data.len())?));
        }
    }
    let (body_index, body) = found?;
    let overlaps = |r: Range<usize>| r.start < body.end && body.start < r.end;
    if overlaps(0..64)
        || overlaps(
            view.section_table_offset()
                ..view.section_table_offset() + view.section_table_bytes().len(),
        )
        || data.get(56..58)? != [0, 0]
    {
        return None;
    }
    for (index, section) in view.sections().enumerate() {
        if section.link() as usize == body_index {
            return None;
        }
        if section.section_type() != SHT_NOBITS && section.size() != 0 {
            let range = section.file_range(data.len())?;
            if index != body_index && overlaps(range) {
                return None;
            }
        }
    }
    let mut relocations = 0;
    for section in view.sections().filter(|s| s.info() as usize == body_index) {
        match section.section_type() {
            SHT_REL | SHT_CREL => return None,
            SHT_RELA => {
                let bytes = data.get(section.file_range(data.len())?)?;
                let (rows, remainder) = bytes.as_chunks::<24>();
                relocations += rows.len();
                if !remainder.is_empty()
                    || relocations > 512
                    || rows
                        .iter()
                        .any(|r| u32::from_le_bytes(r[8..12].try_into().unwrap()) != R_X86_64_64)
                {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(body)
}

// An index must not reinterpret bytes inside the writable data body as a
// member header. Unsupported dialects keep their original eager digest.
fn index_references(data: &[u8], width: usize, offsets: &mut Vec<usize>) -> Option<()> {
    if data.len() > 64 << 10 {
        return None;
    }
    let word = |bytes: &[u8]| -> Option<usize> {
        let value = if width == 4 {
            u64::from(u32::from_be_bytes(bytes.try_into().ok()?))
        } else {
            u64::from_be_bytes(bytes.try_into().ok()?)
        };
        usize::try_from(value).ok()
    };
    let count = word(data.get(..width)?)?;
    let size = count.checked_mul(width)?.checked_add(width)?;
    for entry in data.get(width..size)?.chunks_exact(width) {
        offsets.push(word(entry)?);
    }
    Some(())
}
