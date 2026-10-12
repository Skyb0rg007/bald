//! File-backed RVA reads with a cached export-section mapping.
use super::u32_at;

pub(super) struct Mapping<'a> {
    pub rva: u32,
    pub bytes: &'a [u8],
}

pub(super) fn section<'a>(data: &'a [u8], header: &[u8]) -> Option<Mapping<'a>> {
    let rva = u32_at(header, 12)?;
    let raw = u32_at(header, 20)? as usize;
    let size = u32_at(header, 16)? as usize;
    let remaining = data.get(raw..)?;
    Some(Mapping {
        rva,
        bytes: &remaining[..remaining.len().min(size)],
    })
}

pub(super) struct Reader<'a> {
    pub primary: Mapping<'a>,
    pub data: &'a [u8],
    pub sections: &'a [[u8; 40]],
    pub header_size: u32,
}

impl<'a> Reader<'a> {
    pub fn cache_section(&mut self, rva: u32) {
        if rva
            .checked_sub(self.primary.rva)
            .is_some_and(|offset| (offset as usize) < self.primary.bytes.len())
        {
            return;
        }
        if let Some(mapping) = self.section_mapping(rva) {
            self.primary = mapping;
        }
    }

    #[cold]
    fn section_mapping(&self, rva: u32) -> Option<Mapping<'a>> {
        // PE section headers have ascending RVAs. Binary search bounds cold
        // cross-section reads without allocating another interval index.
        let index = self
            .sections
            .partition_point(|header| u32_at(header, 12).unwrap() <= rva)
            .checked_sub(1)?;
        let header = &self.sections[index];
        let mapping = section(self.data, header)?;
        let offset = rva.checked_sub(mapping.rva)? as usize;
        (offset < mapping.bytes.len()).then_some(mapping)
    }

    #[inline]
    pub fn bytes(&self, rva: u32) -> Option<&'a [u8]> {
        if let Some(offset) = rva.checked_sub(self.primary.rva)
            && (offset as usize) < self.primary.bytes.len()
        {
            return Some(&self.primary.bytes[offset as usize..]);
        }
        self.other(rva)
    }

    // Ordinary DLL metadata occupies one section. Header and cross-section
    // pointers need no index allocation or added per-section work on that path.
    #[cold]
    fn other(&self, rva: u32) -> Option<&'a [u8]> {
        if rva < self.header_size {
            return self
                .data
                .get(..self.data.len().min(self.header_size as usize))?
                .get(rva as usize..);
        }
        let mapping = self.section_mapping(rva)?;
        mapping.bytes.get((rva - mapping.rva) as usize..)
    }
}
