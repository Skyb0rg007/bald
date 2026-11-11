//! LLVM bitcode's IR symbol table ("irsymtab"), read without LLVM.
//! LLVM 5+ embeds linker symbols beside each module, with names in STRTAB_BLOCK.
//! Reading them before plugins gives bitcode native archive selection semantics.
use anyhow::{Context, Result};
pub mod bitstream;
/// Bytes in storage::Header.
pub const HEADER_SIZE: usize = 76;
/// Bytes in one storage::Symbol.
pub const SYMBOL_SIZE: usize = 24;
/// Versions 3 and 4 share the header, module and symbol fields read here.
/// Version 4 adds COMDAT selection kinds; these readers do not decode COMDATs.
/// Other versions must still go through LLVM's reconstruction path.
pub fn has_symbol_layout(table: &[u8]) -> bool {
    table.len() >= HEADER_SIZE && matches!(word(table, 0), Ok(3 | 4))
}
// storage::Symbol::FlagBits.
const FB_UNDEFINED: u32 = 1 << 3;
const FB_WEAK: u32 = 1 << 4;
const FB_COMMON: u32 = 1 << 5;
const FB_GLOBAL: u32 = 1 << 10;
const FB_FORMAT_SPECIFIC: u32 = 1 << 11;
/// The little-endian word at `offset`.
pub fn word(bytes: &[u8], offset: usize) -> Result<usize> {
    let bytes = bytes
        .get(offset..offset.checked_add(4).context("symbol table offset overflow")?)
        .context("truncated LLVM symbol table")?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
}
/// The storage::Range or storage::Str at `offset` of `header`, as a slice of
/// `data` with `stride`-byte elements.
pub fn range<'a>(header: &[u8], offset: usize, data: &'a [u8], stride: usize) -> Result<&'a [u8]> {
    let start = word(header, offset)?;
    let size = word(header, offset + 4)?.checked_mul(stride).context("symbol table size overflow")?;
    data.get(start..start.checked_add(size).context("symbol table range overflow")?)
        .context("LLVM symbol table range out of bounds")
}
/// One global name of a bitcode module, borrowed from the file.
pub type Symbol<'a> = (&'a [u8], SymbolKind);
/// How a bitcode module uses one global name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Defined,
    WeakDefined,
    Common,
    Undefined,
    WeakUndefined,
}
/// The global, non-intrinsic symbols of bitcode `data`, in table order, with
/// names borrowed from it. `None` when the file carries no symbol table this
/// reader understands: callers must then treat the module as opaque.
pub fn linker_symbols(data: &[u8]) -> Option<Vec<Symbol<'_>>> {
    linker_symbols_with_dependencies(data).map(|(symbols, _)| symbols)
}
/// Decode symbols and dependent-library presence in one bitstream traversal.
pub fn linker_symbols_with_dependencies(data: &[u8]) -> Option<(Vec<Symbol<'_>>, bool)> {
    linker_symbols_mapped(data, |symbol, _| symbol)
}
/// Decode ELF visibility alongside symbols without another bitstream traversal.
pub fn linker_symbols_with_visibility(data: &[u8]) -> Option<(Vec<(Symbol<'_>, u8)>, bool)> {
    linker_symbols_mapped(data, |symbol, visibility| (symbol, visibility))
}
fn linker_symbols_mapped<'a, T>(data: &'a [u8], map: impl FnMut(Symbol<'a>, u8) -> T) -> Option<(Vec<T>, bool)> {
    let tables = bitstream::extract(data).ok()?;
    let symbols = read_symbols(tables.symbols, tables.strings, tables.modules, map).ok()??;
    let dependencies = range(tables.symbols, 68, tables.symbols, 8).ok()?;
    for entry in dependencies.as_chunks::<8>().0 {
        range(entry, 0, tables.strings, 1).ok()?;
    }
    Some((symbols, !dependencies.is_empty()))
}
/// The target triple bitcode `data` was compiled for, from its symbol table
/// header. `None` when the file carries no table this reader understands.
pub fn target_triple(data: &[u8]) -> Option<&[u8]> {
    let tables = bitstream::extract(data).ok()?;
    if !has_symbol_layout(tables.symbols) {
        return None;
    }
    range(tables.symbols, 44, tables.strings, 1).ok()
}
/// Serialized COFF directives for a single-module bitcode file. An empty
/// string is authoritative; missing or unfamiliar tables need LLVM's reader.
pub fn coff_linker_options(data: &[u8]) -> Option<&[u8]> {
    let tables = bitstream::extract(data).ok()?;
    if tables.modules != 1 || !has_symbol_layout(tables.symbols) {
        return None;
    }
    range(tables.symbols, 60, tables.strings, 1).ok()
}
/// The major version of the LLVM release that wrote bitcode `data`, from
/// its IDENTIFICATION block (`LLVM23.1.4`), else its symbol table's
/// producer (`23.1.4`). LLVM reads bitcode from its own and older releases
/// only, so this names the oldest LLVM that can compile the file. `None`
/// when no producer is readable or it is not a numbered LLVM release (Apple's
/// clang writes `APPLE_1_...`).
pub fn producer_major(data: &[u8]) -> Option<u32> {
    // Native archive members are expected: reject them without allocating a parse error.
    if !data.starts_with(b"BC\xc0\xde") && !data.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
        return None;
    }
    let producer = bitstream::identification(data).ok()?;
    let version = match producer.as_deref() {
        Some(producer) => producer.strip_prefix(b"LLVM")?,
        None => {
            let tables = bitstream::extract(data).ok()?;
            if !has_symbol_layout(tables.symbols) {
                return None;
            }
            range(tables.symbols, 4, tables.strings, 1).ok()?
        }
    };
    let digits = version.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || version.get(digits).is_some_and(|&b| b != b'.') {
        return None;
    }
    std::str::from_utf8(&version[..digits]).ok()?.parse().ok()
}
/// Apple bitcode may contain target extensions absent from upstream LLVM,
/// including Darwin's arm64 stack-probe lowering. Its release numbering is
/// independent of upstream LLVM, so a newer numbered SDK is not a substitute.
pub fn apple_producer(data: &[u8]) -> bool {
    bitstream::identification(data).ok().flatten().is_some_and(|producer| producer.starts_with(b"APPLE_"))
}
/// The newest [`producer_major`] among the bitcode members of a regular
/// `ar` archive: what libLTO must read if the link extracts them all. `None`
/// for a thin archive (its members are other files), anything else, or an
/// archive without numbered-release bitcode.
pub fn archive_producer_major(data: &[u8]) -> Option<u32> {
    if !data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        return None;
    }
    let mut newest = None;
    let mut offset = bald_ar::ARCHIVE_MAGIC.len();
    // A malformed tail ends the walk; the archive reader reports it.
    while let Ok(header) = bald_ar::Header::at(data, offset) {
        let Some(size) = bald_ar::decimal_field(header.size_field()) else {
            break;
        };
        let Some(mut body) = bald_ar::member_body(data, header.body_start(), size) else {
            break;
        };
        // A BSD long name precedes the member's contents.
        if let Some(length) = header.name_field().strip_prefix(b"#1/") {
            let name = bald_ar::decimal_field(length).unwrap_or(0);
            body = body.get(name..).unwrap_or_default();
        }
        newest = newest.max(producer_major(body));
        let Some(next) = bald_ar::next_member(header.body_start(), size) else {
            break;
        };
        offset = next;
    }
    newest
}

/// A table for other modules than the file holds (`llvm-cat -b`) LLVM rebuilds.
fn read_symbols<'a, T>(
    table: &[u8],
    strings: &'a [u8],
    n: usize,
    mut map: impl FnMut(Symbol<'a>, u8) -> T,
) -> Result<Option<Vec<T>>> {
    if !has_symbol_layout(table) || word(table, 16)? != n {
        return Ok(None);
    }
    let symbols = range(table, 28, table, SYMBOL_SIZE)?;
    let mut out = Vec::with_capacity(symbols.len() / SYMBOL_SIZE);
    for symbol in symbols.as_chunks::<SYMBOL_SIZE>().0 {
        let flags = word(symbol, 20)? as u32;
        if flags & FB_GLOBAL == 0 || flags & FB_FORMAT_SPECIFIC != 0 {
            continue;
        }
        let name = range(symbol, 0, strings, 1)?;
        let weak = flags & FB_WEAK != 0;
        let kind = if flags & FB_UNDEFINED != 0 {
            if weak { SymbolKind::WeakUndefined } else { SymbolKind::Undefined }
        } else if flags & FB_COMMON != 0 {
            SymbolKind::Common
        } else if weak {
            SymbolKind::WeakDefined
        } else {
            SymbolKind::Defined
        };
        // storage::Symbol packs GlobalValue::VisibilityTypes in bits 0..2.
        out.push(map((name, kind), (flags & 7) as u8));
    }
    Ok(Some(out))
}

pub mod sections;
