//! Zero-copy framing for complete core WebAssembly modules.
//! Section contents belong to their consumers; code bodies remain opaque.
#![forbid(unsafe_code)]
use bald_wasm_binary::binary::Reader;
use std::fmt;

/// Why a module's framing is invalid, and where.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    offset: usize,
    kind: ErrorKind,
}

impl Error {
    /// Offset of the failing section's id byte; of the module's end for
    /// the counts checked there; 0 for the header.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input does not begin with a version 1 core module header.
    NotAModule,
    /// A section, or a value inside one, runs past the end of its input.
    Truncated,
    /// A LEB128 integer is truncated, overlong or wider than 32 bits.
    MalformedInteger,
    /// A section id is 128 or more.
    MalformedSectionId,
    /// A custom section's name is not UTF-8.
    MalformedName,
    /// A known section repeats, or follows one it must precede.
    OutOfOrderSection,
    /// A section's contents end before its payload does.
    TrailingBytes,
    /// The code section's body count differs from the function section's.
    FunctionCountMismatch,
    /// The data section's segment count differs from the data count section's.
    DataCountMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self.kind {
            ErrorKind::NotAModule => "expected a core WebAssembly module",
            ErrorKind::Truncated => "truncated WebAssembly input",
            ErrorKind::MalformedInteger => "malformed LEB128 integer",
            ErrorKind::MalformedSectionId => "malformed section id",
            ErrorKind::MalformedName => "custom section name is not UTF-8",
            ErrorKind::OutOfOrderSection => "duplicate or out-of-order section",
            ErrorKind::TrailingBytes => "trailing bytes in section",
            ErrorKind::FunctionCountMismatch => "function/code count mismatch",
            ErrorKind::DataCountMismatch => "data count mismatch",
        };
        write!(f, "at offset {:#x}: {message}", self.offset)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// A failure inside one decoding step. Keeping it one byte keeps the
/// per-body loop's results small; `section` turns it into an [`Error`].
type Step<T> = std::result::Result<T, ErrorKind>;

/// An [`Error`] whose offset `next` attaches. `section` returns the
/// iterator's own result type, so a section passes through without a copy.
const fn fail(kind: ErrorKind) -> Error {
    Error { offset: 0, kind }
}

fn ensure(condition: bool, kind: ErrorKind) -> Step<()> {
    if condition { Ok(()) } else { Err(kind) }
}

// These mirror `Reader`'s own decoders, reporting failure without building
// the `anyhow` error those return, so the framing loop stays as compact.
#[inline]
fn take<'a>(reader: &mut Reader<'a>, length: usize) -> Step<&'a [u8]> {
    let data = bald_binary_read::slice(reader.bytes, reader.pos, length).ok_or(ErrorKind::Truncated)?;
    reader.pos += length;
    Ok(data)
}

#[inline]
fn u32(reader: &mut Reader<'_>) -> Step<u32> {
    // Counts and most lengths take one byte.
    if let Some(&byte) = reader.bytes.get(reader.pos)
        && byte < 0x80
    {
        reader.pos += 1;
        return Ok(u32::from(byte));
    }
    u32_multibyte(reader)
}

#[inline(always)]
fn u32_multibyte(reader: &mut Reader<'_>) -> Step<u32> {
    // Body lengths commonly take two or three bytes.
    if let Some(bytes) = reader.bytes.get(reader.pos..)
        && bytes.len() >= 2
    {
        let low = u32::from(bytes[0] & 0x7f);
        if bytes[1] < 0x80 {
            reader.pos += 2;
            return Ok(low | (u32::from(bytes[1]) << 7));
        }
        if bytes.len() >= 3 && bytes[2] < 0x80 {
            reader.pos += 3;
            return Ok(low | (u32::from(bytes[1] & 0x7f) << 7) | (u32::from(bytes[2]) << 14));
        }
    }
    u32_general(reader)
}

fn u32_general(reader: &mut Reader<'_>) -> Step<u32> {
    // Wasm's u32 fields allow at most five bytes, even when more would fit.
    let end = reader.bytes.len().min(reader.pos.saturating_add(5));
    let value = bald_binary_read::leb128::read_uleb128(&reader.bytes[..end], &mut reader.pos)
        .map_err(|_| ErrorKind::MalformedInteger)?;
    u32::try_from(value).map_err(|_| ErrorKind::MalformedInteger)
}

fn blob<'a>(reader: &mut Reader<'a>) -> Step<&'a [u8]> {
    let length = u32(reader)?;
    take(reader, length as usize)
}

fn finish(reader: &Reader<'_>) -> Step<()> {
    ensure(reader.done(), ErrorKind::TrailingBytes)
}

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
        let header = take(&mut reader, 8).map_err(fail)?;
        if header != b"\0asm\x01\0\0\0" {
            return Err(fail(ErrorKind::NotAModule));
        }
        Ok(Self { reader, order: 0, functions: 0, bodies: 0, data_count: None, data_entries: 0, done: false })
    }

    fn finish(&self) -> Result<()> {
        ensure(self.functions == self.bodies, ErrorKind::FunctionCountMismatch).map_err(fail)?;
        ensure(self.data_count.is_none_or(|n| n == self.data_entries), ErrorKind::DataCountMismatch).map_err(fail)
    }

    fn section(&mut self) -> Result<Section<'a>> {
        let id = take(&mut self.reader, 1).map_err(fail)?[0];
        ensure(id < 128, ErrorKind::MalformedSectionId).map_err(fail)?;
        let length = u32(&mut self.reader).map_err(fail)? as usize;
        let offset = self.reader.pos;
        let data = take(&mut self.reader, length).map_err(fail)?;
        let mut content = Reader::new(data);
        let mut section = Section { id, offset, data, count: None, custom: None };
        if id == 0 {
            let name = blob(&mut content).map_err(fail)?;
            let name = std::str::from_utf8(name).map_err(|_| fail(ErrorKind::MalformedName))?;
            section.custom = Some(Custom { name, data: &data[content.pos..] });
            return Ok(section);
        }
        // Unknown sections are bounded but left to the consumer's format policy.
        let Some(rank) = bald_wasm_binary::binary::section_rank(id) else {
            return Ok(section);
        };
        ensure(rank > self.order, ErrorKind::OutOfOrderSection).map_err(fail)?;
        self.order = rank;
        let count = u32(&mut content).map_err(fail)?;
        section.count = Some(count);
        match id {
            3 => self.functions = count,
            8 => finish(&content).map_err(fail)?,
            10 => {
                self.bodies = count;
                ensure(self.functions == count, ErrorKind::FunctionCountMismatch).map_err(fail)?;
                // No allocations or per-function payload/iterator objects.
                // Each iteration consumes at least one length byte, even for
                // empty bodies, so malicious counts cannot create unbounded work.
                for _ in 0..count {
                    blob(&mut content).map_err(fail)?;
                }
                finish(&content).map_err(fail)?;
            }
            11 => {
                self.data_entries = count;
                ensure(self.data_count.is_none_or(|n| n == count), ErrorKind::DataCountMismatch).map_err(fail)?;
            }
            12 => {
                self.data_count = Some(count);
                finish(&content).map_err(fail)?;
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
            return self.finish().err().map(|error| Err(Error { offset, ..error }));
        }
        let result = self.section().map_err(|error| Error { offset, ..error });
        self.done = result.is_err();
        Some(result)
    }
}

impl std::iter::FusedIterator for Sections<'_> {}
