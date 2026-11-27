//! Zero-copy framing for complete core WebAssembly modules.
//! Section contents belong to their consumers; code bodies remain opaque.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use bald_wasm_binary::binary::Reader;

#[derive(Clone, Copy, Debug)]
pub struct Custom<'a> {
    name: &'a str,
    data: &'a [u8],
}

impl<'a> Custom<'a> {
    #[inline]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// The custom payload after the name.
    #[inline]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    id: u8,
    offset: usize,
    data: &'a [u8],
    count: Option<u32>,
    custom: Option<Custom<'a>>,
}

impl<'a> Section<'a> {
    #[inline]
    pub const fn id(&self) -> u8 {
        self.id
    }

    /// Absolute offset of the payload, including its count or custom name.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    #[inline]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Vector count, or the scalar value for start/data-count sections.
    #[inline]
    pub const fn count(&self) -> Option<u32> {
        self.count
    }

    #[inline]
    pub const fn custom(&self) -> Option<Custom<'a>> {
        self.custom
    }
}

/// Consume the iterator to the end: end-of-module counts are checked last.
pub struct Sections<'a> {
    reader: Reader<'a>,
    order: u8,
    functions: u32,
    bodies: u32,
    data_count: Option<u32>,
    data_entries: u32,
    done: bool,
}

impl<'a> Sections<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        ensure!(reader.take(8)? == b"\0asm\x01\0\0\0", "expected a core WebAssembly module");
        Ok(Self { reader, order: 0, functions: 0, bodies: 0, data_count: None, data_entries: 0, done: false })
    }

    fn finish(&self) -> Result<()> {
        ensure!(self.functions == self.bodies, "function/code count mismatch");
        ensure!(self.data_count.is_none_or(|n| n == self.data_entries), "data count mismatch");
        Ok(())
    }

    fn section(&mut self) -> Result<Section<'a>> {
        let id = self.reader.byte()?;
        ensure!(id < 128, "malformed section id");
        let length = self.reader.u32()? as usize;
        let offset = self.reader.pos;
        let data = self.reader.take(length)?;
        let mut content = Reader::new(data);
        let mut section = Section { id, offset, data, count: None, custom: None };
        if id == 0 {
            let name = content.name_ref()?;
            section.custom = Some(Custom { name, data: &data[content.pos..] });
            return Ok(section);
        }
        // Unknown sections are bounded but left to the consumer's format policy.
        let Some(rank) = bald_wasm_binary::binary::section_rank(id) else {
            return Ok(section);
        };
        ensure!(rank > self.order, "duplicate or out-of-order section");
        self.order = rank;
        let count = content.u32()?;
        section.count = Some(count);
        match id {
            3 => self.functions = count,
            8 => content.finish()?,
            10 => {
                self.bodies = count;
                ensure!(self.functions == count, "function/code count mismatch");
                // No allocations or per-function payload/iterator objects.
                // Each iteration consumes at least one length byte, even for
                // empty bodies, so malicious counts cannot create unbounded work.
                for _ in 0..count {
                    content.blob()?;
                }
                content.finish()?;
            }
            11 => {
                self.data_entries = count;
                ensure!(self.data_count.is_none_or(|n| n == count), "data count mismatch");
            }
            12 => {
                self.data_count = Some(count);
                content.finish()?;
            }
            _ => {}
        }
        Ok(section)
    }
}

impl<'a> Iterator for Sections<'a> {
    type Item = Result<Section<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let offset = self.reader.pos;
        if self.reader.done() {
            self.done = true;
            return self.finish().err().map(|error| Err(error.context(format!("at offset {offset:#x}"))));
        }
        let result = self.section().with_context(|| format!("at section offset {offset:#x}"));
        self.done = result.is_err();
        Some(result)
    }
}

impl std::iter::FusedIterator for Sections<'_> {}
