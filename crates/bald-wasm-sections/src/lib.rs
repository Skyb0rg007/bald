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

    /// What went wrong.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

/// What is wrong with a module's framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ErrorKind {
    /// The input does not begin with the WebAssembly magic number.
    NotWasm = 0,
    /// A WebAssembly binary other than a version 1 core module, such as a
    /// component; the version is the four bytes after the magic.
    UnsupportedVersion = 1,
    /// The header, a section, or a value inside one runs past the end of
    /// its input.
    Truncated = 2,
    /// A LEB128 integer is overlong or wider than 32 bits.
    MalformedLeb128 = 3,
    /// A section id is 128 or more.
    MalformedSectionId(u8) = 4,
    /// A custom section's name is not UTF-8.
    MalformedName = 5,
    /// A known section, with this id, repeats or follows one it must precede.
    OutOfOrderSection(u8) = 6,
    /// A section's contents end before its payload does.
    TrailingBytes = 7,
    /// The code section's body count differs from the function section's.
    FunctionCountMismatch = 8,
    /// The data section's segment count differs from the data count section's.
    DataCountMismatch = 9,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at offset {:#x}: ", self.offset)?;
        match self.kind {
            ErrorKind::NotWasm => f.write_str("not a WebAssembly module"),
            ErrorKind::UnsupportedVersion => f.write_str("unsupported WebAssembly version; expected a core module"),
            ErrorKind::Truncated => f.write_str("truncated WebAssembly input"),
            ErrorKind::MalformedLeb128 => f.write_str("malformed LEB128 integer"),
            ErrorKind::MalformedSectionId(id) => write!(f, "malformed section id {id}"),
            ErrorKind::MalformedName => f.write_str("custom section name is not UTF-8"),
            ErrorKind::OutOfOrderSection(id) => write!(f, "duplicate or out-of-order section {id}"),
            ErrorKind::TrailingBytes => f.write_str("trailing bytes in section"),
            ErrorKind::FunctionCountMismatch => f.write_str("function/code count mismatch"),
            ErrorKind::DataCountMismatch => f.write_str("data count mismatch"),
        }
    }
}

impl std::error::Error for Error {}

/// A result whose error is a framing [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// A failure inside one decoding step. It is one byte, keeping the per-body
/// loop's results small, and shares [`ErrorKind`]'s discriminants, so `fault`
/// turns it into one without a lookup.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Fault {
    Truncated = 2,
    MalformedLeb128 = 3,
    TrailingBytes = 7,
}

type Step<T> = std::result::Result<T, Fault>;

/// An [`Error`] whose offset `next` attaches. `section` returns the
/// iterator's own result type, so a section passes through without a copy.
const fn fail(kind: ErrorKind) -> Error {
    Error { offset: 0, kind }
}

const fn fault(fault: Fault) -> Error {
    fail(match fault {
        Fault::Truncated => ErrorKind::Truncated,
        Fault::MalformedLeb128 => ErrorKind::MalformedLeb128,
        Fault::TrailingBytes => ErrorKind::TrailingBytes,
    })
}

/// Why a module's first eight bytes are not a version 1 core module header.
#[cold]
fn header_error(bytes: &[u8]) -> Error {
    const MAGIC: &[u8; 4] = b"\0asm";
    // A short input that is not even a magic prefix is not WebAssembly.
    let prefix = bytes.len().min(MAGIC.len());
    fail(if bytes[..prefix] != MAGIC[..prefix] {
        ErrorKind::NotWasm
    } else if bytes.len() < 8 {
        ErrorKind::Truncated
    } else {
        ErrorKind::UnsupportedVersion
    })
}

fn ensure(condition: bool, kind: ErrorKind) -> Result<()> {
    if condition { Ok(()) } else { Err(fail(kind)) }
}

// These mirror `Reader`'s own decoders, reporting failure without building
// the `anyhow` error those return, so the framing loop stays as compact.
#[inline]
fn take<'a>(reader: &mut Reader<'a>, length: usize) -> Step<&'a [u8]> {
    let data = bald_binary_read::slice(reader.bytes, reader.pos, length).ok_or(Fault::Truncated)?;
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
    use bald_binary_read::leb128::Leb128Error;
    // Wasm's u32 fields allow at most five bytes, even when more would fit.
    let end = reader.bytes.len().min(reader.pos.saturating_add(5));
    let at_end = end == reader.bytes.len();
    let value =
        bald_binary_read::leb128::read_uleb128(&reader.bytes[..end], &mut reader.pos).map_err(|error| match error {
            // Running out of input is truncation; running out of the five
            // bytes a u32 may use is an overlong encoding.
            Leb128Error::Truncated if at_end => Fault::Truncated,
            Leb128Error::Truncated | Leb128Error::Overflow | Leb128Error::TooLong => Fault::MalformedLeb128,
        })?;
    u32::try_from(value).map_err(|_| Fault::MalformedLeb128)
}

fn blob<'a>(reader: &mut Reader<'a>) -> Step<&'a [u8]> {
    let length = u32(reader)?;
    take(reader, length as usize)
}

fn finish(reader: &Reader<'_>) -> Step<()> {
    if reader.done() { Ok(()) } else { Err(Fault::TrailingBytes) }
}

/// A custom section's name and payload.
#[derive(Clone, Copy, Debug)]
pub struct Custom<'a> {
    name: &'a str,
    data: &'a [u8],
}

impl<'a> Custom<'a> {
    /// The section's name.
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

/// One section: its id and its bounded, otherwise undecoded payload.
#[derive(Clone, Copy, Debug)]
pub struct Section<'a> {
    id: u8,
    offset: usize,
    data: &'a [u8],
    count: Option<u32>,
    custom: Option<Custom<'a>>,
}

impl<'a> Section<'a> {
    /// The section id: 0 for a custom section, 1 to 13 for the known ones,
    /// and up to 127 for sections this crate does not order.
    #[inline]
    pub const fn id(&self) -> u8 {
        self.id
    }

    /// Absolute offset of the payload, including its count or custom name.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// The whole payload, including its count or custom name.
    #[inline]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Vector count, or the scalar value for start/data-count sections.
    #[inline]
    pub const fn count(&self) -> Option<u32> {
        self.count
    }

    /// For a custom section, its name and the payload after it.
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
    /// The sections of the module `bytes`, after checking its header.
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let header = take(&mut reader, 8).map_err(|_| header_error(bytes))?;
        if header != b"\0asm\x01\0\0\0" {
            return Err(header_error(bytes));
        }
        Ok(Self { reader, order: 0, functions: 0, bodies: 0, data_count: None, data_entries: 0, done: false })
    }

    fn finish(&self) -> Result<()> {
        ensure(self.functions == self.bodies, ErrorKind::FunctionCountMismatch)?;
        ensure(self.data_count.is_none_or(|n| n == self.data_entries), ErrorKind::DataCountMismatch)
    }

    fn section(&mut self) -> Result<Section<'a>> {
        let id = take(&mut self.reader, 1).map_err(fault)?[0];
        ensure(id < 128, ErrorKind::MalformedSectionId(id))?;
        let length = u32(&mut self.reader).map_err(fault)? as usize;
        let offset = self.reader.pos;
        let data = take(&mut self.reader, length).map_err(fault)?;
        let mut content = Reader::new(data);
        let mut section = Section { id, offset, data, count: None, custom: None };
        if id == 0 {
            let name = blob(&mut content).map_err(fault)?;
            let name = std::str::from_utf8(name).map_err(|_| fail(ErrorKind::MalformedName))?;
            section.custom = Some(Custom { name, data: &data[content.pos..] });
            return Ok(section);
        }
        // Unknown sections are bounded but left to the consumer's format policy.
        let Some(rank) = bald_wasm_binary::binary::section_rank(id) else {
            return Ok(section);
        };
        ensure(rank > self.order, ErrorKind::OutOfOrderSection(id))?;
        self.order = rank;
        let count = u32(&mut content).map_err(fault)?;
        section.count = Some(count);
        match id {
            3 => self.functions = count,
            8 => finish(&content).map_err(fault)?,
            10 => {
                self.bodies = count;
                ensure(self.functions == count, ErrorKind::FunctionCountMismatch)?;
                // No allocations or per-function payload/iterator objects.
                // Each iteration consumes at least one length byte, even for
                // empty bodies, so malicious counts cannot create unbounded work.
                for _ in 0..count {
                    blob(&mut content).map_err(fault)?;
                }
                finish(&content).map_err(fault)?;
            }
            11 => {
                self.data_entries = count;
                ensure(self.data_count.is_none_or(|n| n == count), ErrorKind::DataCountMismatch)?;
            }
            12 => {
                self.data_count = Some(count);
                finish(&content).map_err(fault)?;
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
