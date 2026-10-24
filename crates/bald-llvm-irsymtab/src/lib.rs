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
        .get(
            offset
                ..offset
                    .checked_add(4)
                    .context("symbol table offset overflow")?,
        )
        .context("truncated LLVM symbol table")?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
}

/// The storage::Range or storage::Str at `offset` of `header`, as a slice of
/// `data` with `stride`-byte elements.
pub fn range<'a>(header: &[u8], offset: usize, data: &'a [u8], stride: usize) -> Result<&'a [u8]> {
    let start = word(header, offset)?;
    let size = word(header, offset + 4)?
        .checked_mul(stride)
        .context("symbol table size overflow")?;
    data.get(
        start
            ..start
                .checked_add(size)
                .context("symbol table range overflow")?,
    )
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
    let tables = bitstream::extract(data).ok()?;
    let symbols = read_symbols(tables.symbols, tables.strings, tables.modules).ok()??;
    Some((symbols, word(tables.symbols, 72).ok()? != 0))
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
    bitstream::identification(data)
        .ok()
        .flatten()
        .is_some_and(|producer| producer.starts_with(b"APPLE_"))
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
fn read_symbols<'a>(table: &[u8], strings: &'a [u8], n: usize) -> Result<Option<Vec<Symbol<'a>>>> {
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
            if weak {
                SymbolKind::WeakUndefined
            } else {
                SymbolKind::Undefined
            }
        } else if flags & FB_COMMON != 0 {
            SymbolKind::Common
        } else if weak {
            SymbolKind::WeakDefined
        } else {
            SymbolKind::Defined
        };
        out.push((name, kind));
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::{
        FB_FORMAT_SPECIFIC, FB_GLOBAL, FB_UNDEFINED, FB_WEAK, SymbolKind, apple_producer,
        linker_symbols, producer_major, target_triple,
    };
    use bald_test_support_bitcode::{Writer, bitcode_with_symtab};

    fn table(symbols: &[(&str, u32)]) -> (Vec<u8>, Vec<u8>) {
        let mut strings = Vec::new();
        let mut table = vec![0u8; 76];
        let put = |table: &mut Vec<u8>, at: usize, value: usize| {
            table[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
        };
        put(&mut table, 0, 3);
        put(&mut table, 16, 1);
        put(&mut table, 28, 76);
        put(&mut table, 32, symbols.len());
        for (name, flags) in symbols {
            let at = table.len();
            table.resize(at + 24, 0);
            put(&mut table, at, strings.len());
            put(&mut table, at + 4, name.len());
            put(&mut table, at + 20, *flags as usize);
            strings.extend_from_slice(name.as_bytes());
        }
        (table, strings)
    }

    #[test]
    fn reads_global_symbols_and_skips_locals_and_intrinsics() {
        let (table, strings) = table(&[
            ("def", FB_GLOBAL),
            ("weak", FB_GLOBAL | FB_WEAK),
            ("common", FB_GLOBAL | (1 << 5)),
            ("undef", FB_GLOBAL | FB_UNDEFINED),
            ("weak_undef", FB_GLOBAL | FB_UNDEFINED | FB_WEAK),
            ("local", 0),
            ("llvm.memcpy", FB_GLOBAL | FB_UNDEFINED | FB_FORMAT_SPECIFIC),
        ]);
        let file = bitcode_with_symtab(&table, &strings);
        let symbols = linker_symbols(&file).unwrap();
        assert_eq!(
            symbols,
            [
                (b"def".as_slice(), SymbolKind::Defined),
                (b"weak", SymbolKind::WeakDefined),
                (b"common", SymbolKind::Common),
                (b"undef", SymbolKind::Undefined),
                (b"weak_undef", SymbolKind::WeakUndefined),
            ]
        );
    }

    #[test]
    fn reads_the_target_triple() {
        let (mut table, mut strings) = table(&[("def", FB_GLOBAL)]);
        let triple = b"aarch64-unknown-linux-gnu";
        table[44..48].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        table[48..52].copy_from_slice(&(triple.len() as u32).to_le_bytes());
        strings.extend_from_slice(triple);
        let file = bitcode_with_symtab(&table, &strings);
        assert_eq!(target_triple(&file), Some(&triple[..]));
        assert_eq!(target_triple(b"BC\xc0\xde"), None);
    }

    #[test]
    fn unknown_layouts_and_missing_tables_are_opaque() {
        let (mut table, strings) = table(&[("def", FB_GLOBAL)]);
        table[0] = 99;
        assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
        assert!(linker_symbols(b"BC\xc0\xde").is_none());
        assert!(linker_symbols(b"not bitcode").is_none());
        let (mut table, strings) = self::table(&[("def", FB_GLOBAL)]);
        table[16] = 2; // Another module count than the file's.
        assert!(linker_symbols(&bitcode_with_symtab(&table, &strings)).is_none());
    }

    /// Bitcode led by an IDENTIFICATION block naming `producer`, as LLVM
    /// writes it: a Char6 array through a local abbreviation, or an
    /// unabridged record when a character is not Char6.
    fn identified(producer: &str) -> Vec<u8> {
        let mut block = Writer::default();
        if producer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            // DEFINE_ABBREV [literal 1, array, char6].
            block.bits(2, 3);
            block.vbr(3, 5);
            block.bits(1, 1);
            block.vbr(1, 8);
            block.bits(0, 1);
            block.bits(3, 3);
            block.bits(0, 1);
            block.bits(4, 3);
            block.bits(4, 3);
            block.vbr(producer.len() as u64, 6);
            for b in producer.bytes() {
                let value = match b {
                    b'a'..=b'z' => b - b'a',
                    b'A'..=b'Z' => b - b'A' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    _ => 62,
                };
                block.bits(u64::from(value), 6);
            }
        } else {
            block.bits(3, 3);
            block.vbr(1, 6);
            block.vbr(producer.len() as u64, 6);
            for b in producer.bytes() {
                block.vbr(u64::from(b), 6);
            }
        }
        block.end();
        let mut file = Writer::bitcode();
        file.block(13, &block.bytes);
        file.block(8, &[0; 4]);
        file.bytes
    }

    #[test]
    fn reads_the_producer_major_version() {
        assert_eq!(producer_major(&identified("LLVM23.1.4")), Some(23));
        assert_eq!(producer_major(&identified("LLVM9.0.1")), Some(9));
        assert_eq!(producer_major(&identified("APPLE_1_1500.3.9.4_0")), None);
        assert_eq!(producer_major(&identified("LLVM")), None);
        // Without an IDENTIFICATION block, the symbol table names it.
        let (mut table, mut strings) = table(&[("def", FB_GLOBAL)]);
        let producer = b"21.1.0git";
        table[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        table[8..12].copy_from_slice(&(producer.len() as u32).to_le_bytes());
        strings.extend_from_slice(producer);
        assert_eq!(
            producer_major(&bitcode_with_symtab(&table, &strings)),
            Some(21)
        );
        assert_eq!(producer_major(b"BC\xc0\xde"), None);
        assert_eq!(producer_major(b"not bitcode"), None);
    }

    #[test]
    fn distinguishes_apple_extensions_from_numbered_llvm_releases() {
        assert!(apple_producer(&identified("APPLE_1_1700.4.4.1_0")));
        assert!(!apple_producer(&identified("LLVM23.1.4")));
        assert!(!apple_producer(b"BC\xc0\xde"));
        assert!(!apple_producer(b"not bitcode"));
    }

    #[test]
    fn version_four_keeps_common_symbol_and_target_fields() {
        let (mut table, mut strings) =
            table(&[("def", FB_GLOBAL), ("ref", FB_GLOBAL | FB_UNDEFINED)]);
        table[0] = 4;
        let triple = b"wasm32-unknown-unknown";
        table[44..48].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        table[48..52].copy_from_slice(&(triple.len() as u32).to_le_bytes());
        strings.extend_from_slice(triple);
        let producer = b"23.1.4";
        table[4..8].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        table[8..12].copy_from_slice(&(producer.len() as u32).to_le_bytes());
        strings.extend_from_slice(producer);
        let file = bitcode_with_symtab(&table, &strings);
        assert_eq!(target_triple(&file), Some(triple.as_slice()));
        assert_eq!(producer_major(&file), Some(23));
        assert_eq!(
            linker_symbols(&file).unwrap(),
            [
                (b"def".as_slice(), SymbolKind::Defined),
                (b"ref", SymbolKind::Undefined)
            ]
        );
        assert!(!super::has_symbol_layout(&table[..75]));
    }

    #[test]
    fn reads_the_newest_producer_among_archive_members() {
        let mut archive = b"!<arch>\n".to_vec();
        let mut member = |name: &str, body: &[u8]| {
            let header = format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                644,
                body.len()
            );
            archive.extend_from_slice(header.as_bytes());
            archive.extend_from_slice(body);
            if body.len() % 2 == 1 {
                archive.push(b'\n');
            }
        };
        member("native.o/", b"\x7fELF");
        member("old.o/", &identified("LLVM18.1.3"));
        member(
            "#1/6",
            &[b"new.o\0".as_slice(), &identified("LLVM23.1.4")].concat(),
        );
        member("apple.o/", &identified("APPLE_1_1500.3.9.4_0"));
        assert_eq!(super::archive_producer_major(&archive), Some(23));
        assert_eq!(
            super::archive_producer_major(&identified("LLVM23.1.4")),
            None
        );
        assert_eq!(super::archive_producer_major(b"!<thin>\n"), None);
    }
}
