//! A PE32+ image's headers, as the fields a patch reads and rewrites.

fn u16_at(image: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(image.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(image: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?))
}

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
    /// File offset of the optional header.
    pub optional: usize,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub dll_characteristics: u16,
    pub sections: Vec<SectionHeader>,
}

impl Headers {
    pub fn parse(image: &[u8]) -> Option<Headers> {
        let pe = u32_at(image, 0x3c)? as usize;
        if image.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let coff = pe + 4;
        let machine = u16_at(image, coff)?;
        let count = usize::from(u16_at(image, coff + 2)?);
        let optional = coff + 20;
        let size = usize::from(u16_at(image, coff + 16)?);
        if u16_at(image, optional)? != 0x20b || size < 240 {
            return None;
        }
        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            let at = optional + size + i * 40;
            sections.push(SectionHeader {
                at,
                name: image.get(at..at + 8)?.try_into().ok()?,
                virtual_size: u32_at(image, at + 8)?,
                rva: u32_at(image, at + 12)?,
                raw_size: u32_at(image, at + 16)?,
                raw_offset: u32_at(image, at + 20)?,
            });
        }
        Some(Headers {
            machine,
            optional,
            section_alignment: u32_at(image, optional + 32)?,
            file_alignment: u32_at(image, optional + 36)?,
            dll_characteristics: u16_at(image, optional + 70)?,
            sections,
        })
    }

    /// File offset of data directory `index`'s [rva, size].
    pub fn directory_at(&self, index: usize) -> usize {
        self.optional + 112 + index * 8
    }

    pub fn directory(&self, image: &[u8], index: usize) -> Option<(u32, u32)> {
        let at = self.directory_at(index);
        Some((u32_at(image, at)?, u32_at(image, at + 4)?))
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
