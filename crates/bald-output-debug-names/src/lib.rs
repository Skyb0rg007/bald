//! Merge compiler-provided DWARF 5 name indexes after their relocations have
//! been applied to the completed image. No DIE scan or DWARF generation.
use anyhow::{Context, Result, ensure};
use bald_binary_read::endian::Endian;
use bald_dwarf_read::Reader;
use rustc_hash::FxHashMap;

mod read;
mod write;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Attr {
    index: u64,
    form: u64,
    value: u64,
}

struct Entry {
    tag: u64,
    attrs: Vec<Attr>,
    parent: Option<usize>,
}

struct Name<'a> {
    bytes: &'a [u8],
    string: u32,
    hash: u32,
    entries: Vec<usize>,
}

#[derive(Default)]
struct Index<'a> {
    units: Vec<u32>,
    augmentation: Vec<u8>,
    names: Vec<Name<'a>>,
    entries: Vec<Entry>,
    by_name: FxHashMap<&'a [u8], usize>,
}

/// One merged DWARF32 index, in the target byte order. As in LLD, DWARF64
/// indexes are refused; type-unit entries are skipped with a warning.
pub fn merge(names: &[u8], strings: &[u8], endian: Endian) -> Result<Vec<u8>> {
    let mut index = Index::default();
    let mut position = 0;
    let mut count = 0;
    while position < names.len() {
        if position != 0 && names[position..].iter().all(|&byte| byte == 0) {
            break;
        }
        let length = endian.read32(names, position).context("truncated .debug_names length")?;
        ensure!(length < 0xffff_fff0, "--debug-names: DWARF64 and reserved index lengths are unsupported");
        let end = position
            .checked_add(4)
            .and_then(|start| start.checked_add(length as usize))
            .filter(|&end| end <= names.len())
            .context(".debug_names unit exceeds its section")?;
        let mut reader = Reader::at(&names[..end], position + 4)?.with_endian(endian);
        read::unit(&mut index, &mut reader, strings, count)?;
        position = end;
        count += 1;
    }
    // A name whose only entries were skipped type-unit entries must not be
    // written with an empty entry list.
    index.names.retain(|name| !name.entries.is_empty());
    write::index(index, endian)
}
