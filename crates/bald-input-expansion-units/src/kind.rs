use bald_ar::{ARCHIVE_MAGIC, THIN_MAGIC};
use bald_elf_types::{ELF_MAGIC, ET_DYN, ET_REL};
use bald_input_scan::is_bitcode;

pub enum Kind {
    Object,
    Archive,
    ThinArchive,
    SharedObject,
    Bitcode,
    Unknown,
}

pub fn detect_kind(data: &[u8]) -> Kind {
    if data.starts_with(ARCHIVE_MAGIC) {
        return Kind::Archive;
    }
    if data.starts_with(THIN_MAGIC) {
        return Kind::ThinArchive;
    }
    if is_bitcode(data) {
        return Kind::Bitcode;
    }
    if data.starts_with(&ELF_MAGIC)
        && let Some(e_type) = bald_binary_read::read_u16_le(data, 16)
            // e_type in a big-endian file's own order.
            .map(|e_type| {
                if data[5] == bald_elf_types::ELFDATA2MSB {
                    e_type.swap_bytes()
                } else {
                    e_type
                }
            })
    {
        return match e_type {
            ET_REL => Kind::Object,
            ET_DYN => Kind::SharedObject,
            _ => Kind::Unknown,
        };
    }
    Kind::Unknown
}
