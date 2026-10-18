//! A PE32 or PE32+ image's headers, as the fields a patch reads and rewrites.

use bald_binary_read::{read_u16_le, read_u32_le};
pub const DIRECTORY_EXCEPTION: usize = 3;
pub const DIRECTORY_BASERELOC: usize = 5;
pub const DIRECTORY_DEBUG: usize = 6;

#[derive(Clone, Debug)]
pub struct SectionHeader {
    /// File offset of the header itself.
    pub at: usize,
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub rva: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
}

#[derive(Clone, Debug)]
pub struct Headers {
    pub machine: u16,
    pub pe32: bool,
    /// File offset of the optional header.
    pub optional: usize,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub dll_characteristics: u16,
    pub sections: Vec<SectionHeader>,
}

impl Headers {
    pub fn parse(image: &[u8]) -> Option<Headers> {
        let pe = read_u32_le(image, 0x3c)? as usize;
        if image.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe + 4;
        let machine = read_u16_le(image, coff)?;
        let count = usize::from(read_u16_le(image, coff + 2)?);
        let optional = coff + 20;
        let size = usize::from(read_u16_le(image, coff + 16)?);
        let pe32 = match read_u16_le(image, optional)? {
            0x10b if size >= 224 => true,
            0x20b if size >= 240 => false,
            _ => return None,
        };
        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            let at = optional + size + i * 40;
            sections.push(SectionHeader {
                at,
                name: image.get(at..at + 8)?.try_into().ok()?,
                virtual_size: read_u32_le(image, at + 8)?,
                rva: read_u32_le(image, at + 12)?,
                raw_size: read_u32_le(image, at + 16)?,
                raw_offset: read_u32_le(image, at + 20)?,
            });
        }
        Some(Headers {
            machine,
            pe32,
            optional,
            section_alignment: read_u32_le(image, optional + 32)?,
            file_alignment: read_u32_le(image, optional + 36)?,
            dll_characteristics: read_u16_le(image, optional + 70)?,
            sections,
        })
    }

    /// A COFF overlay directly following all the current raw sections.
    pub fn overlay_start(&self, image: &[u8]) -> Option<usize> {
        let pointer = read_u32_le(image, self.optional - 12)? as usize;
        let end = self
            .sections
            .iter()
            .map(|s| u64::from(s.raw_offset) + u64::from(s.raw_size))
            .max()
            .unwrap_or(0)
            .max(u64::from(read_u32_le(image, self.optional + 60)?));
        (pointer != 0 && u64::try_from(pointer).ok()? == end && pointer <= image.len())
            .then_some(pointer)
    }

    /// File offset of data directory `index`'s [rva, size].
    pub fn directory_at(&self, index: usize) -> usize {
        self.optional + if self.pe32 { 96 } else { 112 } + index * 8
    }

    pub fn directory(&self, image: &[u8], index: usize) -> Option<(u32, u32)> {
        let at = self.directory_at(index);
        Some((read_u32_le(image, at)?, read_u32_le(image, at + 4)?))
    }

    pub fn size_of_image_at(&self) -> usize {
        self.optional + 56
    }

    /// The file offset of `rva`, within a section's raw data.
    pub fn file_offset(&self, rva: u64) -> Option<u64> {
        self.sections.iter().find_map(|s| {
            let start = u64::from(s.rva);
            (rva >= start && rva < start + u64::from(s.raw_size))
                .then(|| u64::from(s.raw_offset) + rva - start)
        })
    }
}
